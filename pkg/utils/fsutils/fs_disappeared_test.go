package fsutils

import (
	"io"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

type vanishingOpenFS struct {
	fs.FS
	missing string
}

func (v vanishingOpenFS) Open(name string) (fs.File, error) {
	if name == v.missing {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return v.FS.Open(name)
}

func TestWalkDirSkipsDisappearedFileOnOpen(t *testing.T) {
	base := fstest.MapFS{
		"a.txt": &fstest.MapFile{Data: []byte("gone")},
		"b.txt": &fstest.MapFile{Data: []byte("kept")},
	}
	fsys := vanishingOpenFS{FS: base, missing: "a.txt"}

	var visited []string
	err := WalkDir(fsys, ".", func(path string, d fs.DirEntry) bool { return true }, func(path string, d fs.DirEntry, r io.Reader) error {
		visited = append(visited, path)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"b.txt"}, visited)
}
