package library_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/pep440"

	_ "github.com/aquasecurity/trivy/pkg/detector/library/echo" // register Echo supplier
	_ "github.com/aquasecurity/trivy/pkg/detector/library/seal" // register Seal Security supplier
)

func Test_lookupSupplier(t *testing.T) {
	defaultComparer := compare.GenericComparer{}

	tests := []struct {
		name                string
		eco                 ecosystem.Type
		pkgName             string
		pkgVer              string
		wantMatch           library.MatchResult
		wantDefaultComparer bool
	}{
		{
			name:                "seal pip package returns pep440 comparer",
			eco:                 ecosystem.Pip,
			pkgName:             "seal-requests",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:                "seal npm package returns default comparer",
			eco:                 ecosystem.Npm,
			pkgName:             "@seal-security/ejs",
			wantMatch:           library.Matched,
			wantDefaultComparer: true,
		},
		{
			name:                "seal go package returns default comparer",
			eco:                 ecosystem.Go,
			pkgName:             "sealsecurity.io/github.com/foo/bar",
			wantMatch:           library.Matched,
			wantDefaultComparer: true,
		},
		{
			name:                "seal maven package returns default comparer",
			eco:                 ecosystem.Maven,
			pkgName:             "seal.sp1.org.eclipse.jetty:jetty-http",
			wantMatch:           library.Matched,
			wantDefaultComparer: true,
		},
		{
			name:                "seal rubygems package returns default comparer",
			eco:                 ecosystem.RubyGems,
			pkgName:             "seal-rack",
			wantMatch:           library.Matched,
			wantDefaultComparer: true,
		},
		{
			name:                "seal go no-prefix package returns candidate match",
			eco:                 ecosystem.Go,
			pkgName:             "github.com/foo/bar",
			pkgVer:              "1.2.3-sp1",
			wantMatch:           library.Candidate,
			wantDefaultComparer: true,
		},
		{
			name:                "echo pip package returns echo comparer",
			eco:                 ecosystem.Pip,
			pkgName:             "requests",
			pkgVer:              "2.14.2+echo.1",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:                "echo maven package returns echo comparer",
			eco:                 ecosystem.Maven,
			pkgName:             "org.apache.commons:commons-lang3",
			pkgVer:              "3.14.0+echo.1",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:                "echo npm package returns echo comparer",
			eco:                 ecosystem.Npm,
			pkgName:             "@babel/traverse",
			pkgVer:              "7.23.2+echo.1",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:                "echo nuget package returns echo comparer",
			eco:                 ecosystem.NuGet,
			pkgName:             "system.security.cryptography.xml",
			pkgVer:              "8.0.0+echo.1",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:                "echo go package returns echo comparer",
			eco:                 ecosystem.Go,
			pkgName:             "golang.org/x/net",
			pkgVer:              "v0.55.0+echo.1",
			wantMatch:           library.Matched,
			wantDefaultComparer: false,
		},
		{
			name:      "non-supplier pip package returns no match",
			eco:       ecosystem.Pip,
			pkgName:   "requests",
			wantMatch: library.NoMatch,
		},
		{
			name:      "non-supplier npm package returns no match",
			eco:       ecosystem.Npm,
			pkgName:   "ejs",
			wantMatch: library.NoMatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, res := library.LookupSupplier(tt.eco, tt.pkgName, tt.pkgVer)
			require.Equal(t, tt.wantMatch, res)
			if res == library.NoMatch {
				return
			}
			comparer := v.Comparer(tt.eco, defaultComparer)
			if tt.wantDefaultComparer {
				// When no custom comparer is needed, the default should be returned unchanged.
				assert.Equal(t, defaultComparer, comparer)
			} else {
				assert.NotEqual(t, defaultComparer, comparer)
				if v.Name() == "seal" {
					assert.Equal(t, pep440.NewComparer(pep440.AllowLocalSpecifier()), comparer)
				}
			}
		})
	}
}
