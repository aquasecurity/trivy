package flag_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/flag"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestScanFlagGroup_ToOptions(t *testing.T) {
	type fields struct {
		skipDirs         []string
		skipFiles        []string
		offlineScan      bool
		scanners         string
		distro           string
		skipVersionCheck bool
	}
	tests := []struct {
		name      string
		args      []string
		fields    fields
		want      flag.ScanOptions
		assertion require.ErrorAssertionFunc
	}{
		{
			name:   "happy path",
			args:   []string{"alpine:latest"},
			fields: fields{},
			want: flag.ScanOptions{
				Target: "alpine:latest",
			},
			assertion: require.NoError,
		},
		{
			name: "happy path for configs",
			args: []string{"alpine:latest"},
			fields: fields{
				scanners: "misconfig",
			},
			want: flag.ScanOptions{
				Target:   "alpine:latest",
				Scanners: types.Scanners{types.MisconfigScanner},
			},
			assertion: require.NoError,
		},
		{
			name:      "without target (args)",
			args:      []string{},
			fields:    fields{},
			want:      flag.ScanOptions{},
			assertion: require.NoError,
		},
		{
			name: "with two or more targets (args)",
			args: []string{
				"alpine:latest",
				"nginx:latest",
			},
			fields:    fields{},
			want:      flag.ScanOptions{},
			assertion: require.NoError,
		},
		{
			name: "skip two files",
			fields: fields{
				skipFiles: []string{
					"file1",
					"file2",
				},
			},
			want: flag.ScanOptions{
				SkipFiles: []string{
					"file1",
					"file2",
				},
			},
			assertion: require.NoError,
		},
		{
			name: "skip two folders",
			fields: fields{
				skipDirs: []string{
					"dir1",
					"dir2",
				},
			},
			want: flag.ScanOptions{
				SkipDirs: []string{
					"dir1",
					"dir2",
				},
			},
			assertion: require.NoError,
		},
		{
			name: "offline scan",
			fields: fields{
				offlineScan: true,
			},
			want: flag.ScanOptions{
				OfflineScan: true,
			},
			assertion: require.NoError,
		},
		{
			name: "happy path `distro` flag",
			fields: fields{
				distro: "alpine/3.20",
			},
			want: flag.ScanOptions{
				Distro: ftypes.OS{
					Family: "alpine",
					Name:   "3.20",
				},
			},
			assertion: require.NoError,
		},
		{
			name: "sad distro flag",
			fields: fields{
				distro: "sad",
			},
			assertion: require.Error,
		},
		{
			name: "skip version check flag",
			fields: fields{
				skipVersionCheck: true,
			},
			want: flag.ScanOptions{
				SkipVersionCheck: true,
			},
			assertion: require.NoError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(viper.Reset)
			setSliceValue(flag.SkipDirsFlag.ConfigName, tt.fields.skipDirs)
			setSliceValue(flag.SkipFilesFlag.ConfigName, tt.fields.skipFiles)
			setValue(flag.OfflineScanFlag.ConfigName, tt.fields.offlineScan)
			setValue(flag.ScannersFlag.ConfigName, tt.fields.scanners)
			setValue(flag.DistroFlag.ConfigName, tt.fields.distro)
			setValue(flag.SkipVersionCheckFlag.ConfigName, tt.fields.skipVersionCheck)

			// Assert options
			f := &flag.ScanFlagGroup{
				SkipDirs:         flag.SkipDirsFlag.Clone(),
				SkipFiles:        flag.SkipFilesFlag.Clone(),
				OfflineScan:      flag.OfflineScanFlag.Clone(),
				Scanners:         flag.ScannersFlag.Clone(),
				DistroFlag:       flag.DistroFlag.Clone(),
				SkipVersionCheck: flag.SkipVersionCheckFlag.Clone(),
			}

			flags := flag.Flags{f}
			got, err := flags.ToOptions(tt.args)
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got.ScanOptions)
		})
	}
}

// TestScanFlagGroup_SkipDirsDefault goes through cobra, because the default of a CLI flag
// is only applied once the flag is registered and bound.
func TestScanFlagGroup_SkipDirsDefault(t *testing.T) {
	tests := []struct {
		name       string
		cliArgs    []string
		envs       map[string]string
		configYAML string
		want       []string
	}{
		{
			name: "default skips the OSTree deployment and object store",
			want: []string{"/sysroot/ostree"},
		},
		{
			name:    "CLI flag replaces the default",
			cliArgs: []string{"--skip-dirs", "/foo"},
			want:    []string{"/foo"},
		},
		{
			name: "CLI flag can keep the default next to other dirs",
			cliArgs: []string{
				"--skip-dirs", "/foo",
				"--skip-dirs", "/sysroot/ostree",
			},
			want: []string{
				"/foo",
				"/sysroot/ostree",
			},
		},
		{
			name: "environment variable replaces the default",
			envs: map[string]string{"TRIVY_SKIP_DIRS": "/foo,/bar"},
			want: []string{
				"/foo",
				"/bar",
			},
		},
		{
			name: "config file replaces the default",
			configYAML: `
scan:
  skip-dirs:
    - /foo
`,
			want: []string{"/foo"},
		},
		{
			name: "empty list in config file turns the default off",
			configYAML: `
scan:
  skip-dirs: []
`,
			want: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(viper.Reset)

			for k, v := range tt.envs {
				t.Setenv(k, v)
			}

			if tt.configYAML != "" {
				configPath := filepath.Join(t.TempDir(), "trivy.yaml")
				require.NoError(t, os.WriteFile(configPath, []byte(tt.configYAML), 0o644))

				viper.SetConfigFile(configPath)
				require.NoError(t, viper.ReadInConfig())
			}

			cmd := &cobra.Command{
				Use: "test",
				Run: func(*cobra.Command, []string) {},
			}

			flags := flag.Flags{
				&flag.ScanFlagGroup{
					SkipDirs: flag.SkipDirsFlag.Clone(),
				},
			}
			flags.AddFlags(cmd)
			require.NoError(t, cmd.ParseFlags(tt.cliArgs))
			require.NoError(t, flags.Bind(cmd))

			got, err := flags.ToOptions(nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.SkipDirs)
		})
	}
}
