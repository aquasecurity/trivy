package walker

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"testing"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
)

// buildTar produces an in-memory tar archive for fuzz seeds.
func buildTar(entries ...tar.Header) []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, hdr := range entries {
		if err := tw.WriteHeader(&hdr); err != nil {
			continue
		}
		if hdr.Typeflag == tar.TypeReg {
			_, _ = tw.Write(make([]byte, min(hdr.Size, 64)))
		}
	}
	_ = tw.Close()
	return buf.Bytes()
}

func FuzzLayerTarWalk(f *testing.F) {
	seeds := [][]byte{
		buildTar(
			tar.Header{Name: "etc/passwd", Typeflag: tar.TypeReg, Size: 64},
			tar.Header{Name: "usr/bin/app", Typeflag: tar.TypeReg, Size: 16},
		),
		buildTar(
			tar.Header{Name: "../../etc/passwd", Typeflag: tar.TypeReg, Size: 16},
			tar.Header{Name: "etc/.wh..wh..opq", Typeflag: tar.TypeReg},
			tar.Header{Name: "etc/.wh.hostname", Typeflag: tar.TypeReg},
		),
		buildTar(
			tar.Header{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "../../target"},
			tar.Header{Name: "dir/", Typeflag: tar.TypeDir},
			tar.Header{Name: "skip.txt", Typeflag: tar.TypeReg, Size: 8},
		),
		buildTar(
			tar.Header{Name: "lying", Typeflag: tar.TypeReg, Size: 1 << 30},
		),
		[]byte("not a tar archive at all"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		lt := NewLayerTar(Option{
			SkipFiles: []string{"skip.txt"},
			SkipDirs:  []string{"skipdir"},
		})
		_, _, _ = lt.Walk(bytes.NewReader(data), func(filePath string, info os.FileInfo, opener analyzer.Opener) error {
			rc, err := opener()
			if err != nil {
				return err
			}
			defer func() {
				_ = rc.Close()
			}()
			_, _ = io.CopyN(io.Discard, rc, 128)
			return nil
		})
	})
}
