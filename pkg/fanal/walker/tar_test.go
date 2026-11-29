package walker_test

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/walker"
)

func TestLayerTar_Walk(t *testing.T) {
	tests := []struct {
		name        string
		option      walker.Option
		inputFile   string
		analyzeFn   walker.WalkFunc
		wantOpqDirs []string
		wantWhFiles []string
		wantErr     string
	}{
		{
			name:      "happy path",
			inputFile: filepath.Join("testdata", "test.tar"),
			analyzeFn: func(_ string, _ os.FileInfo, _ analyzer.Opener) error {
				return nil
			},
			wantOpqDirs: []string{"etc/"},
			wantWhFiles: []string{"foo/foo"},
		},
		{
			name:      "skip file",
			inputFile: filepath.Join("testdata", "test.tar"),
			option: walker.Option{
				SkipFiles: []string{"/app/myweb/index.html"},
			},
			analyzeFn: func(filePath string, _ os.FileInfo, _ analyzer.Opener) error {
				if filePath == "app/myweb/index.html" {
					assert.Fail(t, "skip files error", "%s should be skipped", filePath)
				}
				return nil
			},
			wantOpqDirs: []string{"etc/"},
			wantWhFiles: []string{"foo/foo"},
		},
		{
			name:      "skip dir",
			inputFile: filepath.Join("testdata", "test.tar"),
			option: walker.Option{
				SkipDirs: []string{"/app"},
			},
			analyzeFn: func(filePath string, _ os.FileInfo, _ analyzer.Opener) error {
				if strings.HasPrefix(filePath, "app") {
					assert.Fail(t, "skip dirs error", "%s should be skipped", filePath)
				}
				return nil
			},
			wantOpqDirs: []string{"etc/"},
			wantWhFiles: []string{"foo/foo"},
		},
		{
			name:      "sad path",
			inputFile: "testdata/test.tar",
			analyzeFn: func(_ string, _ os.FileInfo, _ analyzer.Opener) error {
				return errors.New("error")
			},
			wantErr: "failed to analyze file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open("testdata/test.tar")
			require.NoError(t, err)

			w := walker.NewLayerTar(tt.option)
			gotOpqDirs, gotWhFiles, err := w.Walk(f, tt.analyzeFn)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantOpqDirs, gotOpqDirs)
			assert.Equal(t, tt.wantWhFiles, gotWhFiles)
		})
	}
}

// TestLayerTar_Walk_SkipOSTree walks a layer laid out like an rpm-ostree image (e.g. RHCOS).
func TestLayerTar_Walk_SkipOSTree(t *testing.T) {
	entries := []tar.Header{
		{Name: "usr/", Typeflag: tar.TypeDir},
		{Name: "usr/bin/", Typeflag: tar.TypeDir},
		{Name: "usr/bin/skopeo", Typeflag: tar.TypeReg},
		{Name: "sysroot/", Typeflag: tar.TypeDir},
		{Name: "sysroot/config", Typeflag: tar.TypeReg},
		{Name: "sysroot/ostree/", Typeflag: tar.TypeDir},
		{Name: "sysroot/ostree/deploy/", Typeflag: tar.TypeDir},
		{Name: "sysroot/ostree/deploy/rhcos/deploy/0123abcd.0/usr/bin/skopeo", Typeflag: tar.TypeReg},
		{Name: "sysroot/ostree/repo/", Typeflag: tar.TypeDir},
		{Name: "sysroot/ostree/repo/objects/ab/cdef0123.file", Typeflag: tar.TypeReg},
		// /ostree is a symlink to sysroot/ostree in these images.
		{Name: "ostree", Typeflag: tar.TypeSymlink, Linkname: "sysroot/ostree"},
	}

	tests := []struct {
		name   string
		option walker.Option
		want   []string
	}{
		{
			name: "without skip dirs every copy is walked",
			want: []string{
				"usr/bin/skopeo",
				"sysroot/config",
				"sysroot/ostree/deploy/rhcos/deploy/0123abcd.0/usr/bin/skopeo",
				"sysroot/ostree/repo/objects/ab/cdef0123.file",
			},
		},
		{
			name: "default skip dir",
			option: walker.Option{
				SkipDirs: []string{"/sysroot/ostree"},
			},
			want: []string{
				"usr/bin/skopeo",
				"sysroot/config",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var layer bytes.Buffer
			tw := tar.NewWriter(&layer)
			for _, hdr := range entries {
				hdr.Mode = 0o644
				if hdr.Typeflag == tar.TypeDir {
					hdr.Mode = 0o755
				}
				require.NoError(t, tw.WriteHeader(&hdr))
			}
			require.NoError(t, tw.Close())

			var got []string
			w := walker.NewLayerTar(tt.option)
			_, _, err := w.Walk(&layer, func(filePath string, info os.FileInfo, _ analyzer.Opener) error {
				// The layer walker also passes directories.
				if !info.IsDir() {
					got = append(got, filePath)
				}
				return nil
			})
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
