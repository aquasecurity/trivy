package walker

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
)

func TestFSOnErrorSkipsDisappearedFileButFailsMissingRoot(t *testing.T) {
	w := NewFS()
	root := t.TempDir()

	// Missing root must still return an error.
	missingRoot := filepath.Join(root, "does-not-exist")
	err := w.Walk(missingRoot, Option{}, func(filePath string, info os.FileInfo, opener analyzer.Opener) error {
		return nil
	})
	require.Error(t, err)

	// Disappeared child path inside root must be skipped.
	wrapped := w.onError(root, func(filePath string, d fs.DirEntry, err error) error {
		return fs.ErrNotExist
	})
	require.NoError(t, wrapped(filepath.Join(root, "vanished.tmp"), nil, nil))
	require.Error(t, wrapped(root, nil, nil))
}
