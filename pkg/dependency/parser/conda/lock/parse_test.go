package lock_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/conda/lock"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
)

func TestParse(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantPkgs []ftypes.Package
		wantDeps []ftypes.Dependency
		wantErr  string
	}{
		{
			name: "explicit lock file",
			input: `# This file may be used to create an environment using:
# $ conda create --name <env> --file <this file>
# platform: linux-64
@EXPLICIT
https://repo.anaconda.com/pkgs/main/linux-64/_libgcc_mutex-0.1-main.conda
https://repo.anaconda.com/pkgs/main/linux-64/ca-certificates-2023.08.22-h06a4308_0.conda#md5=abc123
https://conda.anaconda.org/conda-forge/noarch/tzdata-2023c-h71feb2d_0.tar.bz2
`,
			wantPkgs: []ftypes.Package{
				{
					ID:        "_libgcc_mutex@0.1",
					Name:      "_libgcc_mutex",
					Version:   "0.1",
					Locations: ftypes.Locations{{StartLine: 5, EndLine: 5}},
				},
				{
					ID:        "ca-certificates@2023.08.22",
					Name:      "ca-certificates",
					Version:   "2023.08.22",
					Locations: ftypes.Locations{{StartLine: 6, EndLine: 6}},
				},
				{
					ID:        "tzdata@2023c",
					Name:      "tzdata",
					Version:   "2023c",
					Locations: ftypes.Locations{{StartLine: 7, EndLine: 7}},
				},
			},
		},
		{
			name: "conda-lock.yml",
			input: `version: 1
metadata:
  platforms:
    - linux-64
package:
  - name: python
    version: 3.11.6
    manager: conda
    platform: linux-64
    dependencies:
      tzdata: "*"
    category: main
  - name: tzdata
    version: 2023c
    manager: conda
    platform: linux-64
    category: main
  - name: pytest
    version: 7.4.3
    manager: conda
    platform: linux-64
    category: dev
  - name: requests
    version: 2.31.0
    manager: pip
    platform: linux-64
    category: main
`,
			wantPkgs: []ftypes.Package{
				{
					ID:      "pytest@7.4.3",
					Name:    "pytest",
					Version: "7.4.3",
					Dev:     true,
				},
				{
					ID:      "python@3.11.6",
					Name:    "python",
					Version: "3.11.6",
				},
				{
					ID:      "tzdata@2023c",
					Name:    "tzdata",
					Version: "2023c",
				},
			},
			wantDeps: []ftypes.Dependency{
				{
					ID:        "python@3.11.6",
					DependsOn: []string{"tzdata@2023c"},
				},
			},
		},
		{
			name: "invalid explicit archive",
			input: `@EXPLICIT
https://repo.anaconda.com/pkgs/main/linux-64/invalid-archive.zip
`,
			wantErr: "unsupported conda package archive",
		},
		{
			name:    "invalid yaml",
			input:   "package: [unclosed",
			wantErr: "unable to decode conda-lock.yml file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkgs, deps, err := lock.NewParser().Parse(t.Context(), strings.NewReader(tt.input))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantPkgs, pkgs)
			assert.Equal(t, tt.wantDeps, deps)
		})
	}
}
