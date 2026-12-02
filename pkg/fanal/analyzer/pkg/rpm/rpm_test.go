package rpm

import (
	"errors"
	"os"
	"strings"
	"testing"

	rpmdb "github.com/knqyf263/go-rpmdb/pkg"
	"github.com/samber/lo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/digest"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
)

type mockRPMDB struct {
	packages []*rpmdb.PackageInfo
	err      error
}

func (m *mockRPMDB) ListPackages() ([]*rpmdb.PackageInfo, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.packages, nil
}

func Test_rpmPkgAnalyzer_Analyze(t *testing.T) {
	tests := []struct {
		name    string
		input   analyzer.AnalysisInput
		want    int
		wantErr string
	}{
		{
			name: "valid",
			input: analyzer.AnalysisInput{
				FilePath: "testdata/valid",
				Content:  lo.Must(os.Open("testdata/valid")),
			},
			want: 1,
		},
		{
			name: "broken",
			input: analyzer.AnalysisInput{
				FilePath: "testdata/valid",
				Content:  strings.NewReader("broken"),
			},
			want:    0,
			wantErr: "unexpected EOF",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := rpmPkgAnalyzer{}
			got, err := a.Analyze(t.Context(), tt.input)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Len(t, got.PackageInfos, tt.want)
		})
	}
}

func Test_splitFileName(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		wantName string
		wantVer  string
		wantRel  string
		wantErr  bool
	}{
		{
			name:     "valid name",
			filename: "glibc-2.17-307.el7.1.src.rpm",
			wantName: "glibc",
			wantVer:  "2.17",
			wantRel:  "307.el7.1",
			wantErr:  false,
		},
		{
			name:     "invalid name",
			filename: "elasticsearch-5.6.16-1-src.rpm",
			wantName: "",
			wantVer:  "",
			wantRel:  "",
			wantErr:  true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotName, gotVer, gotRel, err := splitFileName(tt.filename)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.wantName, gotName)
			assert.Equal(t, tt.wantVer, gotVer)
			assert.Equal(t, tt.wantRel, gotRel)
		})
	}
}

func Test_rpmPkgAnalyzer_listPkgs(t *testing.T) {
	type mock struct {
		packages []*rpmdb.PackageInfo
		err      error
	}
	tests := []struct {
		name      string
		mock      mock
		wantPkgs  types.Packages
		wantFiles []string
		wantErr   string
	}{
		{
			name: "normal",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "glibc",
						Version:   "2.17",
						Release:   "307.el7.1",
						Arch:      "x86_64",
						SourceRpm: "glibc-2.17-317.el7.src.rpm",
						DirNames: []string{
							"/etc",
							"/lib64",
						},
						DirIndexes: []int32{
							0,
							0,
							1,
						},
						BaseNames: []string{
							"ld.so.conf",
							"rpc",
							"libm-2.27.so",
						},
						SigMD5: "e35b7bd7c7a54c73d4b7f7e18f4a1e4f",
						Vendor: "Red Hat",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "glibc@2.17-307.el7.1.x86_64",
					Name:       "glibc",
					Version:    "2.17",
					Release:    "307.el7.1",
					Arch:       "x86_64",
					SrcName:    "glibc",
					SrcVersion: "2.17",
					SrcRelease: "317.el7",
					Maintainer: "Red Hat",
					Repository: types.PackageRepository{Class: types.RepositoryClassOfficial},
					Digest:     "md5:e35b7bd7c7a54c73d4b7f7e18f4a1e4f",
					Digests: []digest.SourcedDigest{
						{
							Digest: "md5:e35b7bd7c7a54c73d4b7f7e18f4a1e4f",
							Source: digest.SourceRPMSigMD5,
						},
					},
					InstalledFiles: []string{
						"/etc/ld.so.conf",
						"/etc/rpc",
						"/lib64/libm-2.27.so",
					},
				},
			},
			wantFiles: []string{
				"/etc/ld.so.conf",
				"/etc/rpc",
				"/lib64/libm-2.27.so",
			},
		},
		{
			name: "Amazon official package without `Vendor` field",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "curl-minimal",
						Version:   "8.3.0",
						Release:   "1.amzn2023.0.2",
						Arch:      "aarch64",
						SourceRpm: "curl-8.3.0-1.amzn2023.0.2.src.rpm",
						DirNames: []string{
							"/usr/bin/",
							"/usr/lib/",
							"/usr/lib/.build-id/",
							"/usr/lib/.build-id/aa/",
							"/usr/share/man/man1/",
						},
						DirIndexes: []int32{
							0,
							1,
							2,
							3,
							4,
						},
						BaseNames: []string{
							"curl",
							".build-id",
							"aa",
							"d987ea9bc1c73706d12c7a143ee792117851ff",
							"curl.1.gz",
						},
						Vendor: "",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "curl-minimal@8.3.0-1.amzn2023.0.2.aarch64",
					Name:       "curl-minimal",
					Version:    "8.3.0",
					Release:    "1.amzn2023.0.2",
					Arch:       "aarch64",
					SrcName:    "curl",
					SrcVersion: "8.3.0",
					SrcRelease: "1.amzn2023.0.2",
					Repository: types.PackageRepository{Class: types.RepositoryClassOfficial},
					InstalledFiles: []string{
						"/usr/bin/curl",
						"/usr/lib/.build-id",
						"/usr/lib/.build-id/aa",
						"/usr/lib/.build-id/aa/d987ea9bc1c73706d12c7a143ee792117851ff",
						"/usr/share/man/man1/curl.1.gz",
					},
				},
			},
			wantFiles: []string{
				"/usr/bin/curl",
				"/usr/lib/.build-id",
				"/usr/lib/.build-id/aa",
				"/usr/lib/.build-id/aa/d987ea9bc1c73706d12c7a143ee792117851ff",
				"/usr/share/man/man1/curl.1.gz",
			},
		},
		{
			name: "Amazon Corretto package built for Amazon Linux",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "java-21-amazon-corretto-headless",
						Epoch:     new(1),
						Version:   "21.0.12+13",
						Release:   "1.amzn2023.1",
						Arch:      "x86_64",
						SourceRpm: "java-21-amazon-corretto-21.0.12+13-1.amzn2023.1.src.rpm",
						DirNames: []string{
							"/usr/lib/jvm/java-21-amazon-corretto/bin/",
						},
						DirIndexes: []int32{
							0,
						},
						BaseNames: []string{
							"java",
						},
						Vendor: "Amazon",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "java-21-amazon-corretto-headless@21.0.12+13-1.amzn2023.1.x86_64",
					Name:       "java-21-amazon-corretto-headless",
					Epoch:      1,
					Version:    "21.0.12+13",
					Release:    "1.amzn2023.1",
					Arch:       "x86_64",
					SrcName:    "java-21-amazon-corretto",
					SrcEpoch:   1,
					SrcVersion: "21.0.12+13",
					SrcRelease: "1.amzn2023.1",
					Maintainer: "Amazon",
					Repository: types.PackageRepository{Class: types.RepositoryClassOfficial},
					InstalledFiles: []string{
						"/usr/lib/jvm/java-21-amazon-corretto/bin/java",
					},
				},
			},
			wantFiles: []string{
				"/usr/lib/jvm/java-21-amazon-corretto/bin/java",
			},
		},
		{
			// Corretto's own repository also ships generic RPMs for other distributions.
			name: "Amazon Corretto package not built for Amazon Linux",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "java-21-amazon-corretto-devel",
						Epoch:     new(1),
						Version:   "21.0.12.12",
						Release:   "1",
						Arch:      "x86_64",
						SourceRpm: "java-21-amazon-corretto-devel-21.0.12.12-1.src.rpm",
						DirNames: []string{
							"/usr/lib/jvm/java-21-amazon-corretto/bin/",
						},
						DirIndexes: []int32{
							0,
						},
						BaseNames: []string{
							"javac",
						},
						Vendor: "Amazon",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "java-21-amazon-corretto-devel@21.0.12.12-1.x86_64",
					Name:       "java-21-amazon-corretto-devel",
					Epoch:      1,
					Version:    "21.0.12.12",
					Release:    "1",
					Arch:       "x86_64",
					SrcName:    "java-21-amazon-corretto-devel",
					SrcEpoch:   1,
					SrcVersion: "21.0.12.12",
					SrcRelease: "1",
					Maintainer: "Amazon",
					Repository: types.PackageRepository{Class: types.RepositoryClassThirdParty},
				},
			},
		},
		{
			name: "invalid source rpm",
			mock: mock{
				packages: []*rpmdb.PackageInfo{
					{
						Name:      "glibc",
						Version:   "2.17",
						Release:   "307.el7.1",
						Arch:      "x86_64",
						SourceRpm: "invalid",
					},
				},
			},
			wantPkgs: types.Packages{
				{
					ID:         "glibc@2.17-307.el7.1.x86_64",
					Name:       "glibc",
					Version:    "2.17",
					Release:    "307.el7.1",
					Arch:       "x86_64",
					Repository: types.PackageRepository{Class: types.RepositoryClassThirdParty},
				},
			},
		},
		{
			name: "sad path",
			mock: mock{
				err: errors.New("unexpected error"),
			},
			wantErr: "unexpected error",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &mockRPMDB{
				packages: tt.mock.packages,
				err:      tt.mock.err,
			}

			a := newRPMPkgAnalyzer()
			gotPkgs, gotFiles, err := a.listPkgs(t.Context(), m)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			assert.Equal(t, tt.wantPkgs, gotPkgs)
			assert.Equal(t, tt.wantFiles, gotFiles)
		})
	}
}

func Test_packageProvidedByVendor(t *testing.T) {
	tests := []struct {
		name    string
		vendor  string
		release string
		want    bool
	}{
		{name: "Red Hat", vendor: "Red Hat, Inc.", release: "1.el9", want: true},
		{name: "Amazon Linux", vendor: "Amazon Linux", release: "1.amzn2023.0.1", want: true},
		{name: "Amazon Linux without amzn in release", vendor: "Amazon Linux", release: "1", want: true},
		{name: "no vendor, built for Amazon Linux", release: "1.amzn2023.0.2", want: true},
		{name: "no vendor", release: "1.el9", want: false},
		{name: "Amazon Corretto built for Amazon Linux", vendor: "Amazon", release: "1.amzn2023.1", want: true},
		{name: "generic Amazon Corretto rpm", vendor: "Amazon", release: "1", want: false},
		{name: "Amazon Web Services, Inc", vendor: "Amazon Web Services, Inc", release: "1.amzn2023.0.1", want: true},
		{name: "Amazon AWS", vendor: "Amazon AWS", release: "0.amzn2", want: true},
		{name: "Koji", vendor: "Koji", release: "10.amzn2.0.1", want: true},
		{name: "third-party vendor", vendor: "Docker", release: "1.el9", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := packageProvidedByVendor(&rpmdb.PackageInfo{Vendor: tt.vendor, Release: tt.release})
			assert.Equal(t, tt.want, got)
		})
	}
}
