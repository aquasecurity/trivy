package echo

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/go-version/pkg/version"
	"github.com/aquasecurity/trivy-db/pkg/ecosystem"
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/maven"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/npm"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare/pep440"
)

func TestEchoSupplier_Match(t *testing.T) {
	tests := []struct {
		name    string
		eco     ecosystem.Type
		pkgName string
		pkgVer  string
		want    library.MatchResult
	}{
		{
			name:    "pip package with +echo.N suffix",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1",
			want:    library.Matched,
		},
		{
			name:    "pip package without echo suffix",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2",
			want:    library.NoMatch,
		},
		{
			name:    "pip package with different local suffix",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+local.1",
			want:    library.NoMatch,
		},
		{
			name:    "npm package with +echo.1 suffix",
			eco:     ecosystem.Npm,
			pkgName: "nanoid",
			pkgVer:  "3.3.6+echo.1",
			want:    library.Matched,
		},
		{
			name:    "nuget package with +echo.1 suffix",
			eco:     ecosystem.NuGet,
			pkgName: "system.security.cryptography.xml",
			pkgVer:  "8.0.0+echo.1",
			want:    library.Matched,
		},
		{
			name:    "go package with +echo.1 suffix",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0+echo.1",
			want:    library.Matched,
		},
		{
			name:    "go package without v prefix",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "0.26.0+echo.1",
			want:    library.Matched,
		},
		{
			name:    "go package with later metadata identifiers",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0+echo.1.extra.1",
			want:    library.Matched,
		},
		{
			name:    "go package with joined Echo revision",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0+echo.1-extra.1",
			want:    library.NoMatch,
		},
		{
			name:    "go package with malformed core version",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0.1+echo.1",
			want:    library.NoMatch,
		},
		{
			name:    "go package with empty trailing metadata identifier",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0+echo.1.",
			want:    library.NoMatch,
		},
		{
			name:    "go package with zero-padded Echo revision",
			eco:     ecosystem.Go,
			pkgName: "golang.org/x/crypto",
			pkgVer:  "v0.26.0+echo.01",
			want:    library.NoMatch,
		},
		{
			name:    "maven package with +echo.1 suffix",
			eco:     ecosystem.Maven,
			pkgName: "org.springframework:spring-core",
			pkgVer:  "6.1.21+echo.1",
			want:    library.Matched,
		},
		{
			name:    "empty version",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "",
			want:    library.NoMatch,
		},
		{
			name:    "version containing echo but not as local segment",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2-echo.1",
			want:    library.NoMatch,
		},
		{
			name:    "pip package with +echo. but no digits",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.",
			want:    library.NoMatch,
		},
		{
			name:    "pip package with +echo. followed by non-digit",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.beta",
			want:    library.NoMatch,
		},
		{
			name:    "pip package with characters after the echo number",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1foo",
			want:    library.NoMatch,
		},
		{
			name:    "pip package with another segment after the echo number",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1.2",
			want:    library.Matched,
		},
		{
			name:    "pip package with a named segment after the echo number",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1.post1",
			want:    library.Matched,
		},
		{
			name:    "pip package with a dash-separated segment after the echo number",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1-cu118",
			want:    library.Matched,
		},
		{
			name:    "pip package with an underscore-separated segment after the echo number",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+echo.1_cu118",
			want:    library.Matched,
		},
		{
			name:    "pip package with echo segment not at the start of the local version",
			eco:     ecosystem.Pip,
			pkgName: "requests",
			pkgVer:  "2.14.2+cu118.echo.1",
			want:    library.NoMatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := echoSupplier{}
			got := e.Match(tt.eco, tt.pkgName, tt.pkgVer)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestEchoSupplier_Comparer(t *testing.T) {
	pipComparer := pep440.NewComparer(pep440.AllowLocalSpecifier())
	npmComparer := npm.NewComparer(npm.WithBuildMetadata())
	nugetComparer := compare.NewGenericComparer(compare.WithBuildMetadata(version.BuildMetadataOrderNodeSemver))
	goComparer := compare.NewGenericComparer(compare.WithBuildMetadata(version.BuildMetadataOrderNodeSemver))
	supplier := echoSupplier{
		pipComparer:   pipComparer,
		npmComparer:   npmComparer,
		nugetComparer: nugetComparer,
		goComparer:    goComparer,
	}

	tests := []struct {
		name            string
		eco             ecosystem.Type
		defaultComparer compare.Comparer
		want            echoComparer
	}{
		{
			name:            "pip",
			eco:             ecosystem.Pip,
			defaultComparer: pep440.NewComparer(),
			want: echoComparer{
				ecosystem:       ecosystem.Pip,
				defaultComparer: pep440.NewComparer(),
				specialComparer: pipComparer,
			},
		},
		{
			name:            "maven",
			eco:             ecosystem.Maven,
			defaultComparer: maven.Comparer{},
			want: echoComparer{
				ecosystem:       ecosystem.Maven,
				defaultComparer: maven.Comparer{},
				specialComparer: maven.Comparer{},
			},
		},
		{
			name:            "npm",
			eco:             ecosystem.Npm,
			defaultComparer: npm.NewComparer(),
			want: echoComparer{
				ecosystem:       ecosystem.Npm,
				defaultComparer: npm.NewComparer(),
				specialComparer: npmComparer,
			},
		},
		{
			name:            "nuget",
			eco:             ecosystem.NuGet,
			defaultComparer: compare.NewGenericComparer(),
			want: echoComparer{
				ecosystem:       ecosystem.NuGet,
				defaultComparer: compare.NewGenericComparer(),
				specialComparer: nugetComparer,
			},
		},
		{
			name:            "go",
			eco:             ecosystem.Go,
			defaultComparer: compare.NewGenericComparer(),
			want: echoComparer{
				ecosystem:       ecosystem.Go,
				defaultComparer: compare.NewGenericComparer(),
				specialComparer: goComparer,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, supplier.Comparer(tt.eco, tt.defaultComparer))
		})
	}
}

func TestEchoComparer_DataSource(t *testing.T) {
	tests := []struct {
		name       string
		dataSource *dbTypes.DataSource
		want       bool
	}{
		{
			name: "Echo advisory uses the complete version",
			dataSource: &dbTypes.DataSource{
				ID: vulnerability.EchoOSV,
			},
			want: false,
		},
		{
			name: "upstream advisory uses the base version",
			dataSource: &dbTypes.DataSource{
				ID: vulnerability.GHSA,
			},
			want: true,
		},
		{
			name: "advisory without a data source is treated as upstream",
			want: true,
		},
	}

	comparer := echoComparer{
		ecosystem:       ecosystem.Maven,
		defaultComparer: maven.Comparer{},
		specialComparer: maven.Comparer{},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			advisory := dbTypes.Advisory{
				VulnerableVersions: []string{"<=1.2.3"},
				DataSource:         tt.dataSource,
			}
			require.Equal(t, tt.want, comparer.IsVulnerable("1.2.3+echo.1", advisory))
		})
	}
}
