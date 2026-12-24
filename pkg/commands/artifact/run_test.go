package artifact

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
)

func Test_disabledAnalyzers(t *testing.T) {
	tests := []struct {
		name         string
		scanners     types.Scanners
		pkgTypes     []string
		format       types.Format
		wantDisabled []analyzer.Type
		wantEnabled  []analyzer.Type
	}{
		{
			name:     "secret scanner only",
			scanners: types.Scanners{types.SecretScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantDisabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeNpmPkgLock,
				analyzer.TypeJar,
				analyzer.TypeApk,
				analyzer.TypeDpkg,
				analyzer.TypeRpm,
				analyzer.TypeRpmArchive,
				analyzer.TypeExecutable,
			},
			wantEnabled: []analyzer.Type{
				analyzer.TypeOSRelease,
				analyzer.TypeAlpine,
				analyzer.TypeApkRepo,
				analyzer.TypeSecret,
			},
		},
		{
			name:     "secret and misconfig scanners only",
			scanners: types.Scanners{types.MisconfigScanner, types.SecretScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantDisabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeNpmPkgLock,
				analyzer.TypeJar,
				analyzer.TypeExecutable,
			},
			wantEnabled: []analyzer.Type{
				analyzer.TypeOSRelease,
				analyzer.TypeAlpine,
				analyzer.TypeApk,
				analyzer.TypeDpkg,
				analyzer.TypeRpm,
				analyzer.TypeSecret,
				analyzer.TypeDockerfile,
			},
		},
		{
			name:     "vulnerability scanner",
			scanners: types.Scanners{types.VulnerabilityScanner, types.SBOMScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantDisabled: []analyzer.Type{
				analyzer.TypeSecret,
				analyzer.TypeDockerfile,
			},
			wantEnabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeJar,
				analyzer.TypeDpkg,
				analyzer.TypeRpmArchive,
				analyzer.TypeExecutable,
				analyzer.TypeOSRelease,
			},
		},
		{
			name:     "vulnerability scanner without SBOM scanner",
			scanners: types.Scanners{types.VulnerabilityScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantEnabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeDpkg,
			},
		},
		{
			name:     "vulnerability scanner with OS packages only",
			scanners: types.Scanners{types.VulnerabilityScanner, types.SBOMScanner},
			pkgTypes: []string{types.PkgTypeOS},
			format:   types.FormatTable,
			wantDisabled: []analyzer.Type{
				analyzer.TypePom,
			},
			wantEnabled: []analyzer.Type{
				analyzer.TypeDpkg,
			},
		},
		{
			name:     "license scanner",
			scanners: types.Scanners{types.LicenseScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantDisabled: []analyzer.Type{
				analyzer.TypeJar,
			},
			wantEnabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeDpkg,
			},
		},
		{
			name:     "SBOM scanner with misconfig scanner",
			scanners: types.Scanners{types.MisconfigScanner, types.SBOMScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatTable,
			wantEnabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeDpkg,
				analyzer.TypeDockerfile,
			},
		},
		{
			name:     "SBOM format",
			scanners: types.Scanners{types.SBOMScanner},
			pkgTypes: types.PkgTypes,
			format:   types.FormatCycloneDX,
			wantEnabled: []analyzer.Type{
				analyzer.TypePom,
				analyzer.TypeJar,
				analyzer.TypeDpkg,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Enable the RPM archive and executable analyzers, so that only the scanners decide whether they run.
			t.Setenv("TRIVY_EXPERIMENTAL_RPM_ARCHIVE", "true")

			opts := flag.Options{
				ReportOptions: flag.ReportOptions{Format: tt.format},
				PackageOptions: flag.PackageOptions{
					PkgTypes: tt.pkgTypes,
				},
				ScanOptions: flag.ScanOptions{
					Scanners:    tt.scanners,
					SBOMSources: []string{types.SBOMSourceRekor},
				},
				MisconfOptions: flag.MisconfOptions{
					MisconfigScanners: analyzer.TypeConfigFiles,
				},
			}

			got := disabledAnalyzers(opts)
			for _, a := range tt.wantDisabled {
				assert.Contains(t, got, a)
			}
			for _, a := range tt.wantEnabled {
				assert.NotContains(t, got, a)
			}
		})
	}
}
