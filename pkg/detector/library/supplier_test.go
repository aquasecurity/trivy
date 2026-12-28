package library_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	"github.com/aquasecurity/trivy/pkg/detector/library"

	_ "github.com/aquasecurity/trivy/pkg/detector/library/echo" // register Echo supplier
	_ "github.com/aquasecurity/trivy/pkg/detector/library/seal" // register Seal Security supplier
)

func Test_lookupSupplier(t *testing.T) {
	tests := []struct {
		name      string
		eco       ecosystem.Type
		pkgName   string
		pkgVer    string
		wantMatch library.MatchResult
	}{
		{
			name:      "seal pip package matches",
			eco:       ecosystem.Pip,
			pkgName:   "seal-requests",
			wantMatch: library.Matched,
		},
		{
			name:      "seal npm package matches",
			eco:       ecosystem.Npm,
			pkgName:   "@seal-security/ejs",
			wantMatch: library.Matched,
		},
		{
			name:      "seal go package matches",
			eco:       ecosystem.Go,
			pkgName:   "sealsecurity.io/github.com/foo/bar",
			wantMatch: library.Matched,
		},
		{
			name:      "seal maven package matches",
			eco:       ecosystem.Maven,
			pkgName:   "seal.sp1.org.eclipse.jetty:jetty-http",
			wantMatch: library.Matched,
		},
		{
			name:      "seal rubygems package matches",
			eco:       ecosystem.RubyGems,
			pkgName:   "seal-rack",
			wantMatch: library.Matched,
		},
		{
			name:      "seal go no-prefix package returns candidate match",
			eco:       ecosystem.Go,
			pkgName:   "github.com/foo/bar",
			pkgVer:    "1.2.3-sp1",
			wantMatch: library.Candidate,
		},
		{
			name:      "echo pip package matches",
			eco:       ecosystem.Pip,
			pkgName:   "requests",
			pkgVer:    "2.14.2+echo.1",
			wantMatch: library.Matched,
		},
		{
			name:      "echo maven package matches",
			eco:       ecosystem.Maven,
			pkgName:   "org.apache.commons:commons-lang3",
			pkgVer:    "3.14.0+echo.1",
			wantMatch: library.Matched,
		},
		{
			name:      "echo npm package matches",
			eco:       ecosystem.Npm,
			pkgName:   "@babel/traverse",
			pkgVer:    "7.23.2+echo.1",
			wantMatch: library.Matched,
		},
		{
			name:      "echo nuget package matches",
			eco:       ecosystem.NuGet,
			pkgName:   "system.security.cryptography.xml",
			pkgVer:    "8.0.0+echo.1",
			wantMatch: library.Matched,
		},
		{
			name:      "echo go package matches",
			eco:       ecosystem.Go,
			pkgName:   "golang.org/x/net",
			pkgVer:    "v0.55.0+echo.1",
			wantMatch: library.Matched,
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
			require.Equal(t, res != library.NoMatch, v != nil)
		})
	}
}
