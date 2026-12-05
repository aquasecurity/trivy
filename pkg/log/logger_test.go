package log

import (
	"bytes"
	"context"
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
	logger.Log(context.Background(), LevelFatal, "startup failed", Err(errors.New("test error")))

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
