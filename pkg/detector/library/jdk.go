package library

import (
	"fmt"

	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy-db/pkg/db"
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/amazon"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/jdk"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

// detectJDKVulnerabilities detects vulnerabilities for an unpackaged JDK runtime.
//
// For Amazon Corretto builds (identified via IMPLEMENTOR_VERSION / IMPLEMENTOR),
// it prefers AWS ALAS java-*-amazon-corretto advisories in trivy-db so exact
// vendor build/revision fixes are respected without false positives. When no
// ALAS advisories exist for the Corretto major (or for non-Corretto runtimes),
// it falls back to the standard openjdk:: ecosystem driver.
//
// When <JAVA_HOME>/release specifies a JPMS MODULES list (e.g. jlink images),
// vulnerabilities whose Oracle advisory component maps unambiguously to omitted
// non-base JPMS modules are filtered out.
func (d *Driver) detectJDKVulnerabilities(pkg ftypes.Package) ([]types.DetectedVulnerability, error) {
	var (
		vulns []types.DetectedVulnerability
		err   error
	)

	if pkg.JDKInfo != nil {
		if cv, ok := jdk.ParseCorrettoRelease(pkg.Version, pkg.JDKInfo.Implementor, pkg.JDKInfo.ImplementorVersion); ok {
			correttoVulns, matchedALAS, cErr := d.detectCorrettoVulnerabilities(pkg, cv)
			if cErr != nil {
				return nil, cErr
			}
			if matchedALAS {
				vulns = correttoVulns
			} else {
				vulns, err = d.DetectVulnerabilities(pkg.ID, pkg.Name, pkg.Version)
				if err != nil {
					return nil, err
				}
			}
		} else {
			vulns, err = d.DetectVulnerabilities(pkg.ID, pkg.Name, pkg.Version)
			if err != nil {
				return nil, err
			}
		}
	} else {
		vulns, err = d.DetectVulnerabilities(pkg.ID, pkg.Name, pkg.Version)
		if err != nil {
			return nil, err
		}
	}

	if pkg.JDKInfo != nil && len(pkg.JDKInfo.Modules) > 0 {
		vulns = d.filterJDKModules(vulns, pkg.JDKInfo.Modules)
	}

	return vulns, nil
}

func (d *Driver) detectCorrettoVulnerabilities(pkg ftypes.Package, installed jdk.CorrettoVersion) ([]types.DetectedVulnerability, bool, error) {
	pkgName := correttoALASPackageName(installed.Major)
	ac := amazon.NewVulnSrc()

	seen := make(map[string]struct{})
	var advisories []dbTypes.Advisory
	// Prefer Amazon Linux 2023 advisories; supplement with Amazon Linux 2 for older historical CVEs on 11/17.
	for _, release := range []string{"2023", "2"} {
		advs, err := ac.Get(db.GetParams{
			Release: release,
			PkgName: pkgName,
		})
		if err != nil {
			return nil, false, xerrors.Errorf("failed to get Amazon Corretto advisories (%s/%s): %w", release, pkgName, err)
		}
		for _, adv := range advs {
			if _, ok := seen[adv.VulnerabilityID]; ok {
				continue
			}
			seen[adv.VulnerabilityID] = struct{}{}
			advisories = append(advisories, adv)
		}
	}
	if len(advisories) == 0 {
		return nil, false, nil
	}

	installedStr := installed.String()
	var vulns []types.DetectedVulnerability
	for _, adv := range advisories {
		if adv.FixedVersion == "" {
			continue
		}
		fixed, ok := jdk.ParseCorrettoRPMVersion(adv.FixedVersion)
		if !ok {
			continue
		}
		if installed.Compare(fixed) >= 0 {
			continue
		}
		vulns = append(vulns, types.DetectedVulnerability{
			VulnerabilityID:  adv.VulnerabilityID,
			VendorIDs:        adv.VendorIDs,
			PkgID:            pkg.ID,
			PkgName:          pkg.Name,
			InstalledVersion: installedStr,
			FixedVersion:     fixed.String(),
			DataSource:       adv.DataSource,
			Custom:           adv.Custom,
		})
	}
	return vulns, true, nil
}

func (d *Driver) filterJDKModules(vulns []types.DetectedVulnerability, installedModules []string) []types.DetectedVulnerability {
	filtered := make([]types.DetectedVulnerability, 0, len(vulns))
	for _, v := range vulns {
		dbVuln, err := d.dbc.GetVulnerability(v.VulnerabilityID)
		if err == nil && !jdk.ModulesMatch(installedModules, jdk.RequiredModules(dbVuln.Description)) {
			continue
		}
		filtered = append(filtered, v)
	}
	return filtered
}

func correttoALASPackageName(major int) string {
	if major == 8 {
		return "java-1.8.0-amazon-corretto"
	}
	return fmt.Sprintf("java-%d-amazon-corretto", major)
}
