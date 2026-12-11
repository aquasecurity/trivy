package library_test

import (
	"cmp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbTypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/internal/dbtest"
	"github.com/aquasecurity/trivy/pkg/detector/library"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestDetect_JDKCorrettoAndJlinkModules(t *testing.T) {
	amazonDS := &dbTypes.DataSource{
		ID:   vulnerability.Amazon,
		Name: "Amazon Linux Security Center",
		URL:  "https://alas.aws.amazon.com/",
	}
	nvdDS := &dbTypes.DataSource{
		ID:   vulnerability.NVD,
		Name: "National Vulnerability Database",
		URL:  "https://nvd.nist.gov/vuln",
	}

	tests := []struct {
		name string
		pkg  ftypes.Package
		want []types.DetectedVulnerability
	}{
		{
			name: "corretto 8 rev 1 vulnerable to rev 2 fix",
			pkg: ftypes.Package{
				ID:       "openjdk@8.0.452+9",
				Name:     "openjdk",
				Version:  "8.0.452+9",
				FilePath: "opt/corretto8/release",
				JDKInfo: &ftypes.JDKInfo{
					Implementor:        "Amazon.com Inc.",
					ImplementorVersion: "Corretto-8.452.09.1",
				},
			},
			want: []types.DetectedVulnerability{{
				VulnerabilityID:  "CVE-2025-21587",
				PkgID:            "openjdk@8.0.452+9",
				PkgName:          "openjdk",
				PkgPath:          "opt/corretto8/release",
				InstalledVersion: "8.0.452+9-1",
				FixedVersion:     "8.0.452+9-2",
				DataSource:       amazonDS,
			}},
		},
		{
			name: "corretto 8 rev 2 patched with same JAVA_RUNTIME_VERSION",
			pkg: ftypes.Package{
				ID:       "openjdk@8.0.452+9",
				Name:     "openjdk",
				Version:  "8.0.452+9",
				FilePath: "opt/corretto8/release",
				JDKInfo: &ftypes.JDKInfo{
					Implementor:        "Amazon.com Inc.",
					ImplementorVersion: "Corretto-8.452.09.2",
				},
			},
			want: nil,
		},
		{
			name: "corretto 17 jlink runtime excludes omitted java.desktop CVE",
			pkg: ftypes.Package{
				ID:       "openjdk@17.0.13+11",
				Name:     "openjdk",
				Version:  "17.0.13+11",
				FilePath: "opt/jlink/release",
				JDKInfo: &ftypes.JDKInfo{
					Implementor:        "Amazon.com Inc.",
					ImplementorVersion: "Corretto-17.0.13.11.1",
					Modules:            []string{"java.base", "java.logging"},
				},
			},
			want: []types.DetectedVulnerability{{
				VulnerabilityID:  "CVE-2026-114938",
				PkgID:            "openjdk@17.0.13+11",
				PkgName:          "openjdk",
				PkgPath:          "opt/jlink/release",
				InstalledVersion: "17.0.13+11-1",
				FixedVersion:     "17.0.21.1+2-1",
				DataSource:       amazonDS,
			}},
		},
		{
			name: "corretto 17 full runtime keeps java.desktop CVE",
			pkg: ftypes.Package{
				ID:       "openjdk@17.0.13+11",
				Name:     "openjdk",
				Version:  "17.0.13+11",
				FilePath: "opt/full/release",
				JDKInfo: &ftypes.JDKInfo{
					Implementor:        "Amazon.com Inc.",
					ImplementorVersion: "Corretto-17.0.13.11.1",
					Modules:            []string{"java.base", "java.desktop"},
				},
			},
			want: []types.DetectedVulnerability{
				{
					VulnerabilityID:  "CVE-2026-114938",
					PkgID:            "openjdk@17.0.13+11",
					PkgName:          "openjdk",
					PkgPath:          "opt/full/release",
					InstalledVersion: "17.0.13+11-1",
					FixedVersion:     "17.0.21.1+2-1",
					DataSource:       amazonDS,
				},
				{
					VulnerabilityID:  "CVE-2026-91415",
					PkgID:            "openjdk@17.0.13+11",
					PkgName:          "openjdk",
					PkgPath:          "opt/full/release",
					InstalledVersion: "17.0.13+11-1",
					FixedVersion:     "17.0.21+10-1",
					DataSource:       amazonDS,
				},
			},
		},
		{
			name: "non-corretto temurin falls back to openjdk ecosystem",
			pkg: ftypes.Package{
				ID:       "openjdk@17.0.13+11",
				Name:     "openjdk",
				Version:  "17.0.13+11",
				FilePath: "opt/temurin/release",
				JDKInfo: &ftypes.JDKInfo{
					Implementor:        "Eclipse Adoptium",
					ImplementorVersion: "Temurin-17.0.13+11",
					Modules:            []string{"java.base", "java.logging"},
				},
			},
			want: []types.DetectedVulnerability{{
				VulnerabilityID:  "CVE-2026-114938",
				PkgID:            "openjdk@17.0.13+11",
				PkgName:          "openjdk",
				PkgPath:          "opt/temurin/release",
				InstalledVersion: "17.0.13+11",
				FixedVersion:     "17.0.21.1+2",
				DataSource:       nvdDS,
			}},
		},
	}

	_ = dbtest.InitDB(t, []string{
		"testdata/fixtures/corretto.yaml",
		"testdata/fixtures/openjdk.yaml",
		"testdata/fixtures/data-source.yaml",
	})

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := library.Detect(t.Context(), ftypes.JDK, []ftypes.Package{tt.pkg})
			require.NoError(t, err)
			slices.SortFunc(got, func(a, b types.DetectedVulnerability) int {
				return cmp.Compare(a.VulnerabilityID, b.VulnerabilityID)
			})
			assert.Equal(t, tt.want, got)
		})
	}
}
