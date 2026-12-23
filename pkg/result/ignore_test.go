package result

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/clock"
)

func TestParseIgnoreFile(t *testing.T) {
	t.Run("empty path disables the default ignore file", func(t *testing.T) {
		t.Chdir(t.TempDir())
		require.NoError(t, os.WriteFile(".trivyignore", []byte("CVE-2024-1234\n"), 0o600))

		got, err := ParseIgnoreFile(t.Context(), ".trivyignore")
		require.NoError(t, err)
		assert.Len(t, got.Vulnerabilities, 1)

		got, err = ParseIgnoreFile(t.Context(), "")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("happy path valid config file", func(t *testing.T) {
		got, err := ParseIgnoreFile(t.Context(), "testdata/.trivyignore")
		require.NoError(t, err)
		assert.Equal(t, "testdata/.trivyignore", got.FilePath)

		// IDs in .trivyignore are treated as IDs for all scanners
		// as it is unclear which type of security issue they are
		assert.Len(t, got.Vulnerabilities, 9)
		assert.Len(t, got.Misconfigurations, 9)
		assert.Len(t, got.Secrets, 9)
		assert.Len(t, got.Licenses, 9)
		assert.Len(t, got.Crypto, 9)
	})

	t.Run("happy path valid YAML config file", func(t *testing.T) {
		got, err := ParseIgnoreFile(t.Context(), "testdata/.trivyignore.yaml")
		require.NoError(t, err)
		assert.Equal(t, "testdata/.trivyignore.yaml", got.FilePath)
		assert.Len(t, got.Vulnerabilities, 5)
		assert.Len(t, got.Misconfigurations, 4)
		assert.Len(t, got.Secrets, 3)
		assert.Len(t, got.Licenses, 5)
		assert.Len(t, got.Crypto, 2)
	})

	t.Run("expiration date keys in YAML", func(t *testing.T) {
		ignoreFile := filepath.Join(t.TempDir(), ".trivyignore.yaml")
		require.NoError(t, os.WriteFile(ignoreFile, []byte(`vulnerabilities:
  - id: expires-at-future
    expires_at: 2024-01-01
  - id: expires-at-past
    expires_at: 2022-01-01
  - id: expired-at-future
    expired_at: 2024-01-01
  - id: expired-at-past
    expired_at: 2022-01-01
  - id: both-expires-at-future
    expires_at: 2024-01-01
    expired_at: 2022-01-01
  - id: both-expires-at-past
    expires_at: 2022-01-01
    expired_at: 2024-01-01
`), 0o600))

		ctx := clock.With(t.Context(), time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC))
		got, err := ParseIgnoreFile(ctx, ignoreFile)
		require.NoError(t, err)

		future := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
		assert.Equal(t, IgnoreFindings{
			{ID: "expires-at-future", ExpiresAt: future},
			{ID: "expired-at-future", ExpiresAt: future},
			{ID: "both-expires-at-future", ExpiresAt: future},
		}, got.Vulnerabilities)
	})

	t.Run("empty YAML file passed", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "TestParseIgnoreFile-*.yaml")
		require.NoError(t, err)
		defer f.Close()

		_, err = ParseIgnoreFile(t.Context(), f.Name())
		require.NoError(t, err)
	})

	t.Run("invalid YAML file passed", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "TestParseIgnoreFile-*.yaml")
		require.NoError(t, err)
		defer f.Close()

		_, err = f.WriteString("this file is not a yaml file")
		require.NoError(t, err)

		got, err := ParseIgnoreFile(t.Context(), f.Name())
		require.ErrorContains(t, err, "yaml decode error")
		assert.Empty(t, got)
	})

	t.Run("invalid file passed", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "TestParseIgnoreFile-*")
		require.NoError(t, err)
		defer f.Close()

		_, err = f.WriteString("this file is not a valid trivyignore file")
		require.NoError(t, err)

		_, err = ParseIgnoreFile(t.Context(), f.Name())
		require.NoError(t, err) // TODO(simar7): We don't verify correctness, should we?
	})

	t.Run("line too long", func(t *testing.T) {
		f, err := os.CreateTemp(t.TempDir(), "TestParseIgnoreFile-*")
		require.NoError(t, err)
		defer f.Close()

		_, err = f.WriteString("CVE-2024-0001\n" + strings.Repeat("A", bufio.MaxScanTokenSize) + "\nCVE-2024-0002\n")
		require.NoError(t, err)

		got, err := ParseIgnoreFile(t.Context(), f.Name())
		require.ErrorIs(t, err, bufio.ErrTooLong)
		assert.Empty(t, got)
	})

	t.Run("non existing file passed", func(t *testing.T) {
		got, err := ParseIgnoreFile(t.Context(), "does-not-exist.yaml")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

}
