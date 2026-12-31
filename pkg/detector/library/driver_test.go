package library_test

import (
	"cmp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-db/pkg/db"
	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/internal/dbtest"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"

	_ "github.com/aquasecurity/trivy/pkg/detector/library/echo" // register Echo supplier
	_ "github.com/aquasecurity/trivy/pkg/detector/library/seal" // register Seal Security supplier
)

func TestDriver_Detect(t *testing.T) {
	type args struct {
		pkgName string
		pkgVer  string
	}
	tests := []struct {
		name     string
		fixtures []string
		libType  ftypes.LangType
		args     args
		want     []types.DetectedVulnerability
		wantErr  string
	}{
		{
			name: "happy path",
			fixtures: []string{
				"testdata/fixtures/php.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Composer,
			args: args{
				pkgName: "symfony/symfony",
				pkgVer:  "4.2.6",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2019-10909",
					PkgName:          "symfony/symfony",
					InstalledVersion: "4.2.6",
					FixedVersion:     "4.2.7",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GLAD,
						Name: "GitLab Advisory Database Community",
						URL:  "https://gitlab.com/gitlab-org/advisories-community",
					},
				},
			},
		},
		{
			name: "case-sensitive go package",
			fixtures: []string{
				"testdata/fixtures/go.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "github.com/Masterminds/vcs",
				pkgVer:  "v1.13.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2022-21235",
					VendorIDs: []string{
						"GHSA-6635-c626-vj4r",
					},
					PkgName:          "github.com/Masterminds/vcs",
					InstalledVersion: "v1.13.1",
					FixedVersion:     "v1.13.2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GLAD,
						Name: "GitLab Advisory Database Community",
						URL:  "https://gitlab.com/gitlab-org/advisories-community",
					},
				},
			},
		},
		{
			name: "julia package",
			fixtures: []string{
				"testdata/fixtures/julia.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Julia,
			args: args{
				pkgName: "HTTP",
				pkgVer:  "1.10.16",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-52479",
					PkgName:          "HTTP",
					InstalledVersion: "1.10.16",
					FixedVersion:     "1.10.17",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Julia,
						Name: "Julia Ecosystem Security Advisories",
						URL:  "https://github.com/JuliaLang/SecurityAdvisories.jl",
					},
					VendorIDs: []string{
						"JLSEC-2025-1",
					},
				},
			},
		},
		{
			name:     "non-prefixed buckets",
			fixtures: []string{"testdata/fixtures/php-without-prefix.yaml"},
			libType:  ftypes.Composer,
			args: args{
				pkgName: "symfony/symfony",
				pkgVer:  "4.2.6",
			},
			want: nil,
		},
		{
			name: "no patched versions in the advisory",
			fixtures: []string{
				"testdata/fixtures/php.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Composer,
			args: args{
				pkgName: "symfony/symfony",
				pkgVer:  "4.4.6",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2020-5275",
					PkgName:          "symfony/symfony",
					InstalledVersion: "4.4.6",
					FixedVersion:     "4.4.7",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.PhpSecurityAdvisories,
						Name: "PHP Security Advisories Database",
						URL:  "https://github.com/FriendsOfPHP/security-advisories",
					},
				},
			},
		},
		{
			name: "no vulnerable versions in the advisory",
			fixtures: []string{
				"testdata/fixtures/ruby.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Bundler,
			args: args{
				pkgName: "activesupport",
				pkgVer:  "4.1.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2015-3226",
					PkgName:          "activesupport",
					InstalledVersion: "4.1.1",
					FixedVersion:     ">= 4.2.2, ~> 4.1.11",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.RubySec,
						Name: "Ruby Advisory Database",
						URL:  "https://github.com/rubysec/ruby-advisory-db",
					},
				},
			},
		},
		{
			name:     "no vulnerability",
			fixtures: []string{"testdata/fixtures/php.yaml"},
			libType:  ftypes.Composer,
			args: args{
				pkgName: "symfony/symfony",
				pkgVer:  "4.4.7",
			},
		},
		{
			name:     "malformed JSON",
			fixtures: []string{"testdata/fixtures/invalid-type.yaml"},
			libType:  ftypes.Composer,
			args: args{
				pkgName: "symfony/symfony",
				pkgVer:  "5.1.5",
			},
			wantErr: "json unmarshal error",
		},
		{
			name: "duplicated version in advisory",
			fixtures: []string{
				"testdata/fixtures/pip.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "Django",
				pkgVer:  "4.2.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-36053",
					PkgName:          "Django",
					InstalledVersion: "4.2.1",
					FixedVersion:     "4.2.3",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Pip",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip",
					},
				},
			},
		},
		{
			name: "Custom data for vulnerability",
			fixtures: []string{
				"testdata/fixtures/go-custom-data.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoBinary,
			args: args{
				pkgName: "github.com/docker/docker",
				pkgVer:  "23.0.14",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "GHSA-v23v-6jw2-98fq",
					PkgName:          "github.com/docker/docker",
					InstalledVersion: "23.0.14",
					FixedVersion:     "23.0.15, 26.1.5, 27.1.1, 25.0.6",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
					Custom: map[string]any{"Severity": 2.0},
				},
			},
		},
		{
			name: "seal security pip package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "seal-requests",
				pkgVer:  "2.14.2+sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-32681",
					PkgName:          "seal-requests",
					InstalledVersion: "2.14.2+sp1",
					FixedVersion:     "2.14.2+sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security rubygems package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Bundler,
			args: args{
				pkgName: "seal-rack",
				pkgVer:  "2.0.7.0.1.sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-61780",
					PkgName:          "seal-rack",
					InstalledVersion: "2.0.7.0.1.sp1",
					FixedVersion:     "2.0.7.0.1.sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security npm package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Npm,
			args: args{
				pkgName: "@seal-security/ajv",
				pkgVer:  "5.5.2-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-69873",
					PkgName:          "@seal-security/ajv",
					InstalledVersion: "5.5.2-sp1",
					FixedVersion:     "5.5.2-sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security go package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "sealsecurity.io/golang.org/x/crypto",
				pkgVer:  "0.26.0-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-22869",
					PkgName:          "sealsecurity.io/golang.org/x/crypto",
					InstalledVersion: "0.26.0-sp1",
					FixedVersion:     "0.26.0-sp2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security maven package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Pom,
			args: args{
				pkgName: "seal.sp1.org.apache.logging.log4j:log4j-core",
				pkgVer:  "2.13.3",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-68161",
					PkgName:          "seal.sp1.org.apache.logging.log4j:log4j-core",
					InstalledVersion: "2.13.3",
					FixedVersion:     "2.13.3+sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			// No-prefix name (no seal- prefix) detected by the "+spN" version
			// suffix. Also exercises the pip AllowLocalSpecifier comparer on the
			// Matched-by-suffix path and confirms a definitive Seal match does not
			// include the upstream advisory stored in the same fixture.
			name: "seal security pip no-prefix package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "django",
				pkgVer:  "4.2.8+sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-36053",
					PkgName:          "django",
					InstalledVersion: "4.2.8+sp1",
					FixedVersion:     "4.2.8+sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			// No-prefix candidate ("-spN") confirmed against the seal bucket.
			name: "seal security npm no-prefix package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Npm,
			args: args{
				pkgName: "ejs",
				pkgVer:  "3.1.8-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2024-33883",
					PkgName:          "ejs",
					InstalledVersion: "3.1.8-sp1",
					FixedVersion:     "3.1.8-sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			// No-prefix NuGet candidate ("-spN") confirmed against the seal bucket.
			name: "seal security nuget no-prefix package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.NuGet,
			args: args{
				pkgName: "log4net",
				pkgVer:  "2.0.5-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-40021",
					PkgName:          "log4net",
					InstalledVersion: "2.0.5-sp1",
					FixedVersion:     "2.0.5-sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			// A "-spN" NuGet package that is NOT in the seal bucket falls back to
			// the default ecosystem bucket (a real prerelease with the same label).
			name: "nuget package with sp suffix falls back to default bucket",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.NuGet,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "7.0.2-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-10403",
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "7.0.2-sp1",
					FixedVersion:     "7.0.3",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory NuGet",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anuget",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-26171",
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "7.0.2-sp1",
					FixedVersion:     "7.0.3",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory NuGet",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anuget",
					},
				},
			},
		},
		{
			// No-prefix Composer package detected by the "+spN" version suffix.
			// Also exercises the build-metadata-aware comparer and confirms a
			// definitive Seal match does not include the upstream advisory stored
			// in the same fixture.
			name: "seal security composer no-prefix package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Composer,
			args: args{
				pkgName: "phpseclib/phpseclib",
				pkgVer:  "3.0.23+sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2024-27354",
					PkgName:          "phpseclib/phpseclib",
					InstalledVersion: "3.0.23+sp1",
					FixedVersion:     "3.0.23+sp999",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			// "+sp999" sorts above the vulnerable "+sp1" range only when build
			// metadata is significant, so the fixed version reports nothing.
			name: "seal security composer no-prefix package at fixed version",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Composer,
			args: args{
				pkgName: "phpseclib/phpseclib",
				pkgVer:  "3.0.23+sp999",
			},
			want: nil,
		},
		{
			name: "seal security cargo no-prefix package",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Cargo,
			args: args{
				pkgName: "jsonwebtoken",
				pkgVer:  "9.3.0-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-25537",
					PkgName:          "jsonwebtoken",
					InstalledVersion: "9.3.0-sp1",
					FixedVersion:     "9.3.0-sp999, 9.3.1-sp1",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security cargo no-prefix package at fixed version",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Cargo,
			args: args{
				pkgName: "jsonwebtoken",
				pkgVer:  "9.3.1-sp1",
			},
			want: nil,
		},
		{
			name: "seal security cargo no-prefix package with build metadata",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Cargo,
			args: args{
				pkgName: "openssl-src",
				pkgVer:  "300.1.1-sp1+3.1.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-2650",
					PkgName:          "openssl-src",
					InstalledVersion: "300.1.1-sp1+3.1.1",
					FixedVersion:     "300.1.1-sp2+3.1.1",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.Seal,
						Name: "Seal Security Database",
						URL:  "http://vulnfeed.sealsecurity.io/v1/osv/renamed/vulnerabilities.zip",
					},
				},
			},
		},
		{
			name: "seal security cargo no-prefix package with build metadata at fixed version",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Cargo,
			args: args{
				pkgName: "openssl-src",
				pkgVer:  "300.1.1-sp2+3.1.1",
			},
			want: nil,
		},
		{
			name: "seal security rust binary no-prefix package at fixed version",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.RustBinary,
			args: args{
				pkgName: "jsonwebtoken",
				pkgVer:  "9.3.1-sp1",
			},
			want: nil,
		},
		{
			name: "cargo package with sp suffix falls back to default bucket",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Cargo,
			args: args{
				pkgName: "time",
				pkgVer:  "0.2.22-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2020-26235",
					PkgName:          "time",
					InstalledVersion: "0.2.22-sp1",
					FixedVersion:     "0.2.23",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Rust",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Arust",
					},
				},
			},
		},
		{
			// A "-spN" Go package that is NOT in the seal bucket falls back to the
			// default ecosystem bucket (e.g. a real package that happens to use the
			// same suffix). Confirms the candidate fallback behavior.
			name: "go package with sp suffix falls back to default bucket",
			fixtures: []string{
				"testdata/fixtures/seal.yaml",
				"testdata/fixtures/go.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "github.com/Masterminds/vcs",
				pkgVer:  "v1.13.1-sp1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2022-21235",
					VendorIDs: []string{
						"GHSA-6635-c626-vj4r",
					},
					PkgName:          "github.com/Masterminds/vcs",
					InstalledVersion: "v1.13.1-sp1",
					FixedVersion:     "v1.13.2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GLAD,
						Name: "GitLab Advisory Database Community",
						URL:  "https://gitlab.com/gitlab-org/advisories-community",
					},
				},
			},
		},
		{
			name: "plain go package uses upstream advisory",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.22.0",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-45288",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "echo go package below Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.21.0+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2023-45288",
					VendorIDs: []string{
						"GHSA-4v7x-pqxf-cx7m",
						"ECHO-326d-6f7d-c967",
					},
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.21.0+echo.1",
					FixedVersion:     "v0.22.0+echo.1",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.21.0+echo.1",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "zero-padded Go revision stays on the upstream advisory",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoBinary,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.22.0+echo.01",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-45288",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0+echo.01",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0+echo.01",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "echo go package at Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.22.0+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0+echo.1",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "echo go package above Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoBinary,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.22.0+echo.2",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0+echo.2",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "echo go package with later metadata segments",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.GoModule,
			args: args{
				pkgName: "golang.org/x/net",
				pkgVer:  "v0.22.0+echo.1.extra.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-10503",
					PkgName:          "golang.org/x/net",
					InstalledVersion: "v0.22.0+echo.1.extra.1",
					FixedVersion:     "0.23.0",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Go",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Ago",
					},
				},
			},
		},
		{
			name: "echo pip package",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "wheel",
				pkgVer:  "0.45.1+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2026-24049",
					VendorIDs: []string{
						"ECHO-3d34-cec5-cf72",
					},
					PkgName:          "wheel",
					InstalledVersion: "0.45.1+echo.1",
					FixedVersion:     "0.45.1+echo.2",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-24050",
					PkgName:          "wheel",
					InstalledVersion: "0.45.1+echo.1",
					FixedVersion:     "0.45.2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Pip",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip",
					},
				},
			},
		},
		{
			name: "echo pip package with the fixed version",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "wheel",
				pkgVer:  "0.45.1+echo.2",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-24050",
					PkgName:          "wheel",
					InstalledVersion: "0.45.1+echo.2",
					FixedVersion:     "0.45.2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Pip",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip",
					},
				},
			},
		},
		{
			name: "echo pip package with a newer echo revision than the fixed one",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "wheel",
				pkgVer:  "0.45.1+echo.10",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-24050",
					PkgName:          "wheel",
					InstalledVersion: "0.45.1+echo.10",
					FixedVersion:     "0.45.2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Pip",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip",
					},
				},
			},
		},
		{
			name: "echo pip package with an upstream fixed version",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "torch",
				pkgVer:  "2.12.0+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2025-3000",
					VendorIDs: []string{
						"ECHO-9320-f34e-79db",
					},
					PkgName:          "torch",
					InstalledVersion: "2.12.0+echo.1",
					FixedVersion:     "2.13.0",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
			},
		},
		{
			name: "echo pip package with the upstream fixed version",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "torch",
				pkgVer:  "2.13.0+echo.1",
			},
			want: nil,
		},
		{
			// Withdrawn Echo entries are not stored in the vulnerability DB, so
			// they follow the same path as a package with no Echo advisory.
			name: "echo pip package with no active Echo advisory falls back to upstream",
			fixtures: []string{
				"testdata/fixtures/pip.yaml",
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.PythonPkg,
			args: args{
				pkgName: "Django",
				pkgVer:  "4.2.1+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2023-36053",
					PkgName:          "Django",
					InstalledVersion: "4.2.1+echo.1",
					FixedVersion:     "4.2.3",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Pip",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Apip",
					},
				},
			},
		},
		{
			name: "echo maven package below both fixes",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Jar,
			args: args{
				pkgName: "org.springframework:spring-core",
				pkgVer:  "6.1.20+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2025-41242",
					VendorIDs: []string{
						"GHSA-r936-gwx5-v52f",
						"ECHO-ad95-71e3-575b",
					},
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.20+echo.1",
					FixedVersion:     "6.2.10",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID: "CVE-2025-41249",
					VendorIDs: []string{
						"GHSA-jmp9-x22r-554x",
						"ECHO-57ea-7cc7-5775",
					},
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.20+echo.1",
					FixedVersion:     "6.1.21+echo.1",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-10203",
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.20+echo.1",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Maven",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven",
					},
				},
			},
		},
		{
			name: "echo maven package above the Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Jar,
			args: args{
				pkgName: "org.springframework:spring-core",
				pkgVer:  "6.1.21+echo.10",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2025-41242",
					VendorIDs: []string{
						"GHSA-r936-gwx5-v52f",
						"ECHO-ad95-71e3-575b",
					},
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.21+echo.10",
					FixedVersion:     "6.2.10",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
			},
		},
		{
			name: "echo maven package at the upstream fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Jar,
			args: args{
				pkgName: "org.springframework:spring-core",
				pkgVer:  "6.2.10+echo.1",
			},
			want: nil,
		},
		{
			name: "plain maven package uses upstream advisories",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.Jar,
			args: args{
				pkgName: "org.springframework:spring-core",
				pkgVer:  "6.1.20",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2025-41249",
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.20",
					FixedVersion:     "6.1.22",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Maven",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven",
					},
				},
				{
					VulnerabilityID:  "CVE-2026-10203",
					PkgName:          "org.springframework:spring-core",
					InstalledVersion: "6.1.20",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory Maven",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven",
					},
				},
			},
		},
		{
			name: "echo npm package below both fixes",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.NodePkg,
			args: args{
				pkgName: "nanoid",
				pkgVer:  "3.3.6+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2026-67213",
					VendorIDs: []string{
						"GHSA-2v37-7h3g-55p8",
						"ECHO-4872-5a8d-5e5f",
					},
					PkgName:          "nanoid",
					InstalledVersion: "3.3.6+echo.1",
					FixedVersion:     "3.3.18",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID: "CVE-2026-73086",
					VendorIDs: []string{
						"GHSA-xwg4-73v4-xw9w",
						"ECHO-bc75-657e-24f9",
					},
					PkgName:          "nanoid",
					InstalledVersion: "3.3.6+echo.1",
					FixedVersion:     "3.3.6+echo.2",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID: "GHSA-xwg4-73v4-xw9w",
					VendorIDs: []string{
						"CVE-2026-73086",
					},
					PkgName:          "nanoid",
					InstalledVersion: "3.3.6+echo.1",
					FixedVersion:     "3.3.7",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory npm",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anpm",
					},
				},
			},
		},
		{
			name: "echo npm package above the Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.NodePkg,
			args: args{
				pkgName: "nanoid",
				pkgVer:  "3.3.6+echo.10",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2026-67213",
					VendorIDs: []string{
						"GHSA-2v37-7h3g-55p8",
						"ECHO-4872-5a8d-5e5f",
					},
					PkgName:          "nanoid",
					InstalledVersion: "3.3.6+echo.10",
					FixedVersion:     "3.3.18",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID: "GHSA-xwg4-73v4-xw9w",
					VendorIDs: []string{
						"CVE-2026-73086",
					},
					PkgName:          "nanoid",
					InstalledVersion: "3.3.6+echo.10",
					FixedVersion:     "3.3.7",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory npm",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anpm",
					},
				},
			},
		},
		{
			name: "echo npm package at the upstream fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.NodePkg,
			args: args{
				pkgName: "nanoid",
				pkgVer:  "3.3.18+echo.1",
			},
			want: nil,
		},
		{
			name: "echo nuget package below both fixes",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.DotNetCore,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "7.0.2+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-10403",
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "7.0.2+echo.1",
					FixedVersion:     "7.0.3",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.GHSA,
						Name: "GitHub Security Advisory NuGet",
						URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Anuget",
					},
				},
				{
					VulnerabilityID: "CVE-2026-26171",
					VendorIDs: []string{
						"GHSA-w3x6-4m5h-cxqf",
						"ECHO-08ee-db76-1049",
					},
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "7.0.2+echo.1",
					FixedVersion:     "8.0.0+echo.1",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
				{
					VulnerabilityID: "CVE-2026-96959",
					VendorIDs: []string{
						"GHSA-c399-9853-6jmj",
						"ECHO-a9c4-3288-b534",
					},
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "7.0.2+echo.1",
					FixedVersion:     "8.0.5",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
			},
		},
		{
			name: "echo nuget package at the Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.DotNetCore,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "8.0.0+echo.1",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2026-96959",
					VendorIDs: []string{
						"GHSA-c399-9853-6jmj",
						"ECHO-a9c4-3288-b534",
					},
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "8.0.0+echo.1",
					FixedVersion:     "8.0.5",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
			},
		},
		{
			name: "echo nuget package above the Echo fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.DotNetCore,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "8.0.0+echo.10",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID: "CVE-2026-96959",
					VendorIDs: []string{
						"GHSA-c399-9853-6jmj",
						"ECHO-a9c4-3288-b534",
					},
					PkgName:          "System.Security.Cryptography.Xml",
					InstalledVersion: "8.0.0+echo.10",
					FixedVersion:     "8.0.5",
					DataSource: &dbTypes.DataSource{
						ID:   "echo-osv",
						Name: "Echo OSV",
						URL:  "https://advisory.echohq.com/osv/all.zip",
					},
				},
			},
		},
		{
			name: "echo nuget package at the upstream fix",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.DotNetCore,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "8.0.5+echo.1",
			},
			want: nil,
		},
		{
			name: "plain nuget package does not use Echo advisories",
			fixtures: []string{
				"testdata/fixtures/echo.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.DotNetCore,
			args: args{
				pkgName: "System.Security.Cryptography.Xml",
				pkgVer:  "8.0.0",
			},
			want: nil,
		},
		{
			name: "openjdk runtime package",
			fixtures: []string{
				"testdata/fixtures/openjdk.yaml",
				"testdata/fixtures/data-source.yaml",
			},
			libType: ftypes.JDK,
			args: args{
				pkgName: "openjdk",
				pkgVer:  "17.0.13+11",
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-114938",
					PkgName:          "openjdk",
					InstalledVersion: "17.0.13+11",
					FixedVersion:     "17.0.21.1+2",
					DataSource: &dbTypes.DataSource{
						ID:   vulnerability.NVD,
						Name: "National Vulnerability Database",
						URL:  "https://nvd.nist.gov/vuln",
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Initialize DB
			_ = dbtest.InitDB(t, tt.fixtures)
			defer db.Close()

			driver, ok := library.NewDriver(tt.libType)
			require.True(t, ok)

			got, err := driver.DetectVulnerabilities("", tt.args.pkgName, tt.args.pkgVer)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}

			// Compare
			require.NoError(t, err)
			// The order of advisories from the DB is not guaranteed
			slices.SortFunc(got, func(a, b types.DetectedVulnerability) int {
				return cmp.Compare(a.VulnerabilityID, b.VulnerabilityID)
			})
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestNewDriver_JDK(t *testing.T) {
	driver, ok := library.NewDriver(ftypes.JDK)
	require.True(t, ok)
	assert.Equal(t, "openjdk", driver.Type())
}
