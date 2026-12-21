package lock

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

func Test_lockAnalyzer_Analyze(t *testing.T) {
	tests := []struct {
		name     string
		filePath string
		content  string
		want     *analyzer.AnalysisResult
		wantErr  string
	}{
		{
			name:     "explicit lock file",
			filePath: "conda-linux-64.lock",
			content: `# platform: linux-64
@EXPLICIT
https://repo.anaconda.com/pkgs/main/linux-64/bzip2-1.0.8-h5eee18b_6.conda
`,
			want: &analyzer.AnalysisResult{
				Applications: []types.Application{
					{
						Type:     types.CondaLock,
						FilePath: "conda-linux-64.lock",
						Packages: types.Packages{
							{
								ID:        "bzip2@1.0.8",
								Name:      "bzip2",
								Version:   "1.0.8",
								Locations: ftypesLocations(3),
							},
						},
					},
				},
			},
		},
		{
			name:     "empty lock file",
			filePath: "conda-lock.yml",
			content:  "version: 1\npackage: []\n",
		},
		{
			name:     "invalid explicit file",
			filePath: "conda-linux-64.lock",
			content:  "@EXPLICIT\nhttps://example.com/bad.zip\n",
			wantErr:  "unable to parse conda lock file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := lockAnalyzer{}
			got, err := a.Analyze(t.Context(), analyzer.AnalysisInput{
				FilePath: tt.filePath,
				Content:  strings.NewReader(tt.content),
			})
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func ftypesLocations(line int) types.Locations {
	return types.Locations{{StartLine: line, EndLine: line}}
}

func Test_lockAnalyzer_Required(t *testing.T) {
	tests := []struct {
		filePath string
		want     bool
	}{
		{filePath: "conda-lock.yml", want: true},
		{filePath: "dir/conda-lock.yaml", want: true},
		{filePath: "conda-linux-64.lock", want: true},
		{filePath: "dir/conda-osx-arm64.lock", want: true},
		{filePath: "conda-.lock", want: false},
		{filePath: "environment.yml", want: false},
		{filePath: "poetry.lock", want: false},
	}
	a := lockAnalyzer{}
	for _, tt := range tests {
		t.Run(tt.filePath, func(t *testing.T) {
			assert.Equal(t, tt.want, a.Required(tt.filePath, nil))
		})
	}
}
