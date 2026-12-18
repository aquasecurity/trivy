package os

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resetForTest resets all global state for testing
func resetForTest() {
	tempDirOnce = sync.OnceValues(initTempDir)
	initialized.Store(false)
}

// setTempDir points the system temp dir at dir for the test, stops the test
// if os.TempDir ignores it, and resets the global state.
func setTempDir(t *testing.T, dir string) {
	t.Helper()
	dir = filepath.Clean(dir)
	for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(name, dir)
	}
	require.Equal(t, dir, os.TempDir(), "os.TempDir ignores TMPDIR, TMP and TEMP")
	resetForTest()
	t.Cleanup(resetForTest)
}

func TestTempDir(t *testing.T) {
	setTempDir(t, t.TempDir())
	t.Cleanup(func() {
		_ = Cleanup()
	})

	got, err := TempDir()
	require.NoError(t, err)

	// Should be under system temp dir with trivy- prefix
	assert.True(t, strings.HasPrefix(got, filepath.Join(os.TempDir(), "trivy-")))

	// Directory should exist
	_, err = os.Stat(got)
	require.NoError(t, err)
}

func TestTempDir_Error(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	setTempDir(t, file)

	dir, err := TempDir()
	require.Error(t, err)
	assert.Empty(t, dir)

	dir2, err2 := TempDir()
	require.ErrorIs(t, err2, err)
	assert.Empty(t, dir2)
	assert.False(t, initialized.Load())
	require.NoError(t, Cleanup())

	_, err2 = CreateTemp("", "test-") //nolint: usetesting
	require.ErrorIs(t, err2, err)
	_, err2 = MkdirTemp("", "test-") //nolint: usetesting
	require.ErrorIs(t, err2, err)

	// The system temp dir should stay
	assert.FileExists(t, file)
}

func TestCreateTemp(t *testing.T) {
	setTempDir(t, t.TempDir())

	tests := []struct {
		name    string
		pattern string
	}{
		{
			name:    "simple pattern",
			pattern: "test-",
		},
		{
			name:    "empty pattern",
			pattern: "",
		},
		{
			name:    "pattern with extension",
			pattern: "test-*.txt",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Test with empty dir (should use process-specific dir)
			file, err := CreateTemp("", tt.pattern) //nolint: usetesting
			require.NoError(t, err)
			t.Cleanup(func() {
				_ = file.Close()
				_ = Cleanup()
				resetForTest()
			})

			// File should exist
			_, err = os.Stat(file.Name())
			require.NoError(t, err)

			// File should be under a trivy- prefixed temp directory
			assert.True(t, strings.HasPrefix(file.Name(), filepath.Join(os.TempDir(), "trivy-")))

			// Test with specific dir
			customDir := t.TempDir()
			file2, err := CreateTemp(customDir, tt.pattern)
			require.NoError(t, err)
			defer file2.Close()

			// File should exist and be in custom dir
			_, err = os.Stat(file2.Name())
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(file2.Name(), customDir))
		})
	}
}

func TestMkdirTemp(t *testing.T) {
	setTempDir(t, t.TempDir())

	tests := []struct {
		name    string
		pattern string
	}{
		{
			name:    "simple pattern",
			pattern: "test-",
		},
		{
			name:    "empty pattern",
			pattern: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Cleanup(func() {
				Cleanup()
				resetForTest()
			})

			// Test with empty dir (should use process-specific dir)
			dir, err := MkdirTemp("", tt.pattern) //nolint:usetesting
			require.NoError(t, err)

			// Directory should exist
			_, err = os.Stat(dir)
			require.NoError(t, err)

			// Directory should be under a trivy- prefixed temp directory
			assert.True(t, strings.HasPrefix(dir, filepath.Join(os.TempDir(), "trivy-")))

			// Test with specific dir
			customParent := t.TempDir()
			dir2, err := MkdirTemp(customParent, tt.pattern) //nolint:usetesting
			require.NoError(t, err)

			// Directory should exist and be in custom parent
			_, err = os.Stat(dir2)
			require.NoError(t, err)
			assert.True(t, strings.HasPrefix(dir2, customParent))
		})
	}
}

func TestCleanup(t *testing.T) {
	tmp := t.TempDir()
	setTempDir(t, tmp)
	// A file, and an old directory named like that of another Trivy process
	otherFile := filepath.Join(tmp, "trivy-keep")
	require.NoError(t, os.WriteFile(otherFile, nil, 0o600))
	otherDir := filepath.Join(tmp, "trivy-123456789")
	require.NoError(t, os.Mkdir(otherDir, 0o700))
	old := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	require.NoError(t, os.Chtimes(otherDir, old, old))

	// Create a temp file
	file, err := CreateTemp("", "test-") //nolint: usetesting
	require.NoError(t, err)
	filename := file.Name()
	require.NoError(t, file.Close())

	// Get the trivy temp directory (parent of the file)
	dir, err := TempDir()
	require.NoError(t, err)
	_, err = os.Stat(dir)
	require.NoError(t, err)

	// File should exist
	_, err = os.Stat(filename)
	require.NoError(t, err)

	// Cleanup
	err = Cleanup()
	require.NoError(t, err)

	// File should be gone
	_, err = os.Stat(filename)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Directory should be gone
	_, err = os.Stat(dir)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Other entries of the system temp dir should stay
	assert.FileExists(t, otherFile)
	assert.DirExists(t, otherDir)
}

func TestTempDirUniqueness(t *testing.T) {
	// Each call to initTempDir should produce a unique directory
	setTempDir(t, t.TempDir())
	dir1, err := TempDir()
	require.NoError(t, err)

	// Reset and get another dir
	resetForTest()
	dir2, err := TempDir()
	require.NoError(t, err)

	assert.NotEqual(t, dir1, dir2, "two separate initializations should produce different directories")
}
