package mapfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestReadDirSkipsDisappearedUnderlyingFile(t *testing.T) {
	dir := t.TempDir()
	keepPath := filepath.Join(dir, "keep.txt")
	gonePath := filepath.Join(dir, "gone.txt")
	require.NoError(t, os.WriteFile(keepPath, []byte("ok"), 0o600))
	require.NoError(t, os.WriteFile(gonePath, []byte("bye"), 0o600))

	fsys := New()
	require.NoError(t, fsys.WriteFile("keep.txt", keepPath))
	require.NoError(t, fsys.WriteFile("gone.txt", gonePath))

	// Remove the underlying file after it was registered in mapfs.
	require.NoError(t, os.Remove(gonePath))

	entries, err := fsys.ReadDir(".")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "keep.txt", entries[0].Name())
}
