package seal

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/aquasecurity/go-version/pkg/version"
	"github.com/aquasecurity/trivy-db/pkg/db"
	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/pep440"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

// Seal Security appends an ecosystem-specific patch-level suffix to the upstream
// version of a no-prefix package. Each ecosystem uses its own separator, so the
// suffix is matched per ecosystem rather than with a single shared pattern.
//
// Both public ("spN") and private ("spNpM") sealed versions are matched: a
// private version carries an extra "pM" iteration on top of the sealed version
// (e.g. "2.7.4-sp2p1"). See
// https://docs.sealsecurity.io/reference/naming-and-versioning/sp-model and
// https://docs.sealsecurity.io/reference/naming-and-versioning/per-ecosystem
var (
	// Maven, PyPI and Composer: "$version+spN[pM]" (e.g. "9.4.48+sp1", "4.2.8+sp1p1").
	plusSealSuffix = regexp.MustCompile(`\+sp\d+(?:p\d+)?$`)
	// npm and NuGet: "$version-spN[pM]" (e.g. "3.1.8-sp1", "2.0.5-sp1p1").
	dashSealSuffix = regexp.MustCompile(`-sp\d+(?:p\d+)?$`)
	// Cargo: "$version-spN[pM]", optionally followed by the upstream build metadata
	// (e.g. "9.3.1-sp1", "300.1.1-sp1+3.1.1").
	cargoSealSuffix = regexp.MustCompile(`^[^+]+-sp\d+(?:p\d+)?(?:\+[0-9A-Za-z.-]+)?$`)
	// Go: "$version-spN[pM]", optionally followed by the "+incompatible" build
	// metadata Go adds to major-version-2+ modules without a /vN path
	// (e.g. "v1.1.1-sp1", "v2.0.0-sp1p1+incompatible").
	goSealSuffix = regexp.MustCompile(`-sp\d+(?:p\d+)?(?:\+incompatible)?$`)
	// RubyGems: "$version.0.1.spN[pM]" (e.g. "2.0.7.0.1.sp1", "2.0.7.0.1.sp1p1").
	rubySealSuffix = regexp.MustCompile(`\.0\.1\.sp\d+(?:p\d+)?$`)

	// noPrefixRules describes how to recognize a no-prefix Seal package by its
	// version suffix. "+spN" suffixes cannot collide with real versions
	// (Matched); "-spN" and ".0.1.spN" can also appear on real packages as
	// prerelease labels, so they are confirmed against the Seal advisory bucket
	// (Candidate).
	noPrefixRules = map[ecosystem.Type]struct {
		suffix *regexp.Regexp
		result library.MatchResult
	}{
		ecosystem.Maven:    {plusSealSuffix, library.Matched},
		ecosystem.Pip:      {plusSealSuffix, library.Matched},
		ecosystem.Composer: {plusSealSuffix, library.Matched},
		ecosystem.Npm:      {dashSealSuffix, library.Candidate},
		ecosystem.NuGet:    {dashSealSuffix, library.Candidate},
		ecosystem.Cargo:    {cargoSealSuffix, library.Candidate},
		ecosystem.Go:       {goSealSuffix, library.Candidate},
		ecosystem.RubyGems: {rubySealSuffix, library.Candidate},
	}
)

func init() {
	library.RegisterSupplier(sealSecurity{
		pipComparer:      pep440.NewComparer(pep440.AllowLocalSpecifier()),
		composerComparer: compare.NewGenericComparer(compare.WithBuildMetadata(version.BuildMetadataOrderNodeSemver)),
	})
}

// sealSecurity matches packages patched by Seal Security.
// Seal Security provides patched versions of open source packages with their own
// vulnerability advisories. Seal ships packages under two naming schemes:
//
// Renamed packages carry an ecosystem-specific name prefix:
//   - Maven:   seal.sp*.$groupId:$artifactId (e.g. seal.sp1, seal.sp2)
//   - npm:     @seal-security/$name
//   - Python:  seal-$name
//   - Go:      sealsecurity.io/$name
//   - Ruby:    seal-$name
//   - Cargo:   seal-$name
//
// No-prefix packages keep the upstream name and only add a version suffix
// (e.g. "+sp1"/"-sp1"/".sp1"). They are detected by that suffix:
//   - Maven/PyPI/Composer: the "+spN" suffix cannot collide with real versions,
//     so a suffix match is authoritative (Matched).
//   - Go/npm/Ruby/NuGet/Cargo: the "-spN"/".spN" suffix can also appear on real
//     packages, so a suffix match is only a Candidate, confirmed against the
//     Seal advisory bucket (see library.Driver.advisories).
//
// NuGet and Composer packages are only shipped under the no-prefix scheme.
//
// See also: pkg/detector/ospkg/seal/ for the OS package equivalent.
type sealSecurity struct {
	pipComparer      compare.Comparer
	composerComparer compare.Comparer
}

func (sealSecurity) Name() string {
	return string(ftypes.SupplierSeal)
}

// Match determines whether a package is provided by Seal Security.
// It expects a normalized package name (see vulnerability.NormalizePkgName).
func (sealSecurity) Match(eco ecosystem.Type, pkgName, pkgVer string) library.MatchResult {
	// Renamed packages carry an ecosystem-specific name prefix and are always authoritative.
	if isRenamed(eco, pkgName) {
		return library.Matched
	}
	// No-prefix packages keep the upstream name and are recognized by their version suffix.
	if rule, ok := noPrefixRules[eco]; ok && rule.suffix.MatchString(pkgVer) {
		return rule.result
	}
	return library.NoMatch
}

// isRenamed reports whether the package name carries a Seal prefix.
func isRenamed(eco ecosystem.Type, pkgName string) bool {
	switch eco {
	case ecosystem.Maven:
		// e.g. seal.sp1.org.eclipse.jetty:jetty-http
		rest, ok := strings.CutPrefix(pkgName, "seal.sp")
		return ok && rest != "" && unicode.IsDigit(rune(rest[0]))
	case ecosystem.Pip, ecosystem.RubyGems, ecosystem.Cargo:
		// e.g. seal-django, seal-rack, seal-regex
		return strings.HasPrefix(pkgName, "seal-")
	case ecosystem.Npm:
		// e.g. @seal-security/ejs
		return strings.HasPrefix(pkgName, "@seal-security/")
	case ecosystem.Go:
		// e.g. sealsecurity.io/github.com/Masterminds/goutils
		return strings.HasPrefix(pkgName, "sealsecurity.io/")
	}
	return false
}

func (s sealSecurity) bucketPrefix(eco ecosystem.Type) string {
	return fmt.Sprintf("%s %s::", s.Name(), eco)
}

// Advisories returns advisories from the Seal Security bucket.
func (s sealSecurity) Advisories(dbc db.Config, eco ecosystem.Type, pkgName string) ([]dbTypes.Advisory, error) {
	return dbc.GetAdvisories(s.bucketPrefix(eco), pkgName)
}

// Comparer returns a version comparer for the given ecosystem.
// For pip (Python), it enables local version specifiers to correctly handle
// Seal Security version suffixes (e.g. "4.2.8+sp1").
// For Composer, it makes the "+spN" build metadata significant, since SemVer
// otherwise ignores it and "3.0.23+sp1" would equal "3.0.23+sp999".
// For other ecosystems, it returns the default comparer unchanged.
func (s sealSecurity) Comparer(eco ecosystem.Type, defaultComparer compare.Comparer) compare.Comparer {
	switch eco {
	case ecosystem.Pip:
		return s.pipComparer
	case ecosystem.Composer:
		return s.composerComparer
	}
	return defaultComparer
}
