package echo

import (
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/aquasecurity/go-version/pkg/version"
	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/npm"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/pep440"
	"github.com/aquasecurity/trivy/pkg/set"
)

var (
	// echoLocalSegmentRe matches the "+echo.N" version segment used by the
	// existing Echo ecosystems.
	echoLocalSegmentRe = regexp.MustCompile(`\+echo\.\d+([._-]|$)`)

	// echoSemverSegmentRe requires the numeric Echo revision to be a complete
	// SemVer build identifier. Additional metadata identifiers remain valid,
	// but a "-" joined identifier (e.g. "+echo.1-extra") is rejected, unlike
	// echoLocalSegmentRe used by the other Echo ecosystems.
	echoSemverSegmentRe = regexp.MustCompile(`\+echo\.(0|[1-9]\d*)(\.|$)`)
)

func init() {
	library.RegisterSupplier(echoSupplier{
		pipComparer:   pep440.NewComparer(pep440.AllowLocalSpecifier()),
		npmComparer:   npm.NewComparer(npm.WithBuildMetadata()),
		nugetComparer: compare.NewGenericComparer(compare.WithBuildMetadata(version.BuildMetadataOrderNodeSemver)),
		goComparer:    compare.NewGenericComparer(compare.WithBuildMetadata(version.BuildMetadataOrderNodeSemver)),
	})
}

// echoSupplier matches language packages patched by Echo.
// Echo provides patched versions of Python (pip), Java (maven), JavaScript
// (npm), .NET (NuGet), and Go packages identified by a "+echo.N" version segment.
type echoSupplier struct {
	pipComparer   compare.Comparer
	npmComparer   compare.Comparer
	nugetComparer compare.Comparer
	goComparer    compare.Comparer
}

func (echoSupplier) Name() string {
	return "echo"
}

// Match determines whether a package is provided by Echo.
// Echo packages are identified by a "+echo.N" segment anywhere in the version
// string, where N is a numeric revision (e.g. "2.14.2+echo.1" or "2.14.2+echo.1.post1").
func (echoSupplier) Match(eco ecosystem.Type, _, pkgVer string) library.MatchResult {
	switch eco {
	case ecosystem.Go:
		if strings.Contains(pkgVer, "+echo.") &&
			echoSemverSegmentRe.MatchString(pkgVer) &&
			isValidGoSemVer(pkgVer) {
			return library.Matched
		}
		return library.NoMatch
	case ecosystem.Pip, ecosystem.Maven, ecosystem.Npm, ecosystem.NuGet:
	default:
		return library.NoMatch
	}
	if strings.Contains(pkgVer, "+echo.") && echoLocalSegmentRe.MatchString(pkgVer) {
		return library.Matched
	}
	return library.NoMatch
}

// isValidGoSemVer gates the lenient go-version comparer used below: without
// it, a malformed version that merely contains a "+echo." substring would
// still be routed to the Echo bucket instead of the upstream advisory.
func isValidGoSemVer(ver string) bool {
	return semver.IsValid(ver) || semver.IsValid("v"+ver)
}

func (e echoSupplier) bucketPrefix(eco ecosystem.Type) string {
	return fmt.Sprintf("%s %s::", e.Name(), eco)
}

// Advisories combines upstream and Echo advisories, preferring Echo when the
// primary vulnerability IDs match.
func (e echoSupplier) Advisories(dbc db.Config, eco ecosystem.Type, pkgName string) ([]dbTypes.Advisory, error) {
	echoAdvisories, err := dbc.GetAdvisories(e.bucketPrefix(eco), pkgName)
	if err != nil {
		return nil, err
	}
	upstreamAdvisories, err := dbc.GetAdvisories(string(eco)+"::", pkgName)
	if err != nil {
		return nil, fmt.Errorf("failed to get upstream advisories: %w", err)
	}

	echoIDs := set.New[string]()
	for _, adv := range echoAdvisories {
		echoIDs.Append(adv.VulnerabilityID)
	}

	merged := make([]dbTypes.Advisory, 0, len(upstreamAdvisories)+len(echoAdvisories))
	for _, adv := range upstreamAdvisories {
		if !echoIDs.Contains(adv.VulnerabilityID) {
			merged = append(merged, adv)
		}
	}
	return append(merged, echoAdvisories...), nil
}

// Comparer returns a version comparer for the given ecosystem.
// pip, npm, NuGet, and Go get comparers that keep the "+echo.N" suffix significant,
// PEP 440 local versions and SemVer build metadata are otherwise ignored;
// Maven's default comparer already orders Echo revisions correctly. Upstream
// advisories are evaluated with the ecosystem comparer.
func (e echoSupplier) Comparer(eco ecosystem.Type, defaultComparer compare.Comparer) compare.Comparer {
	specialComparer := defaultComparer
	switch eco {
	case ecosystem.Pip:
		specialComparer = e.pipComparer
	case ecosystem.Npm:
		specialComparer = e.npmComparer
	case ecosystem.NuGet:
		specialComparer = e.nugetComparer
	case ecosystem.Go:
		specialComparer = e.goComparer
	}
	return echoComparer{
		ecosystem:       eco,
		defaultComparer: defaultComparer,
		specialComparer: specialComparer,
	}
}

// echoComparer selects the comparison rules according to the advisory source.
// Echo advisories compare the complete Echo version, while upstream Maven
// advisories compare the base version because Maven orders X+echo.N above X.
type echoComparer struct {
	ecosystem       ecosystem.Type
	defaultComparer compare.Comparer
	specialComparer compare.Comparer
}

func (c echoComparer) IsVulnerable(ver string, adv dbTypes.Advisory) bool {
	if adv.DataSource != nil && adv.DataSource.ID == vulnerability.EchoOSV {
		return c.specialComparer.IsVulnerable(ver, adv)
	}
	if c.ecosystem == ecosystem.Maven {
		ver, _, _ = strings.Cut(ver, "+echo.")
	}
	return c.defaultComparer.IsVulnerable(ver, adv)
}
