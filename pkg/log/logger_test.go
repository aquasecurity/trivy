package log

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestJSONHandler(t *testing.T) {
	var output bytes.Buffer
	logger := New(newJSONHandler(&output, LevelInfo))
	logger.Debug("hidden")
	logger.Info("listening", String("address", "localhost:8080"))
	logger.Log(t.Context(), LevelFatal, "startup failed", Err(errors.New("test error")))

	decoder := json.NewDecoder(&output)
	var record map[string]any
	require.NoError(t, decoder.Decode(&record))
	assert.Equal(t, "INFO", record[slog.LevelKey])
	assert.Equal(t, "listening", record[slog.MessageKey])
	assert.Equal(t, "localhost:8080", record["address"])

	record = nil
	require.NoError(t, decoder.Decode(&record))
	assert.Equal(t, "FATAL", record[slog.LevelKey])
	assert.Equal(t, "startup failed", record[slog.MessageKey])
	assert.Equal(t, "test error", record["err"])
	assert.ErrorIs(t, decoder.Decode(&record), io.EOF)
}

func TestJSONHandlerContext(t *testing.T) {
	ctx := WithContextPrefix(t.Context(), "vuln")
	ctx = WithContextAttrs(ctx, FilePath("/a/sbom.json"))

	var textOutput, jsonOutput bytes.Buffer
	New(NewHandler(&textOutput, nil)).InfoContext(ctx, "Loaded")
	assert.Contains(t, textOutput.String(), `[vuln] Loaded`)
	assert.Contains(t, textOutput.String(), `file_path="/a/sbom.json"`)

	logger := New(newJSONHandler(&jsonOutput, LevelInfo)).With(Prefix("default"))
	logger.InfoContext(ctx, "Loaded")
	logger.WithGroup("scan").With(String("target", "image")).InfoContext(ctx, "Loaded", Prefix("override"))
	logger.Info("Loaded")

	decoder := json.NewDecoder(&jsonOutput)
	var record map[string]any
	require.NoError(t, decoder.Decode(&record))
	assert.Equal(t, "Loaded", record[slog.MessageKey])
	assert.Equal(t, "vuln", record[prefixKey])
	assert.Equal(t, "/a/sbom.json", record["file_path"])

	record = nil
	require.NoError(t, decoder.Decode(&record))
	assert.Equal(t, map[string]any{
		"target":    "image",
		"file_path": "/a/sbom.json",
		prefixKey:   "override",
	}, record["scan"])
	assert.NotContains(t, record, prefixKey)

	record = nil
	require.NoError(t, decoder.Decode(&record))
	assert.Equal(t, "default", record[prefixKey])
}
