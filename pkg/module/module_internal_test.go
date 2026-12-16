package module

import (
	"context"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/types"
)

// freeRecorder wraps the exported free() function to record the result of each call,
// as the module ignores the errors returned by free().
type freeRecorder struct {
	api.Function
	calls  int
	errors []error
}

func (f *freeRecorder) Call(ctx context.Context, params ...uint64) ([]uint64, error) {
	res, err := f.Function.Call(ctx, params...)
	f.calls++
	if err != nil {
		f.errors = append(f.errors, err)
	}
	return res, err
}

func TestWasmModule_Free(t *testing.T) {
	if runtime.GOOS == "windows" {
		// WASM tests difficult on Windows
		t.Skip("Test satisfied adequately by Linux tests")
	}

	// WASM modules must be generated before running the tests.
	code, err := os.ReadFile("testdata/happy/happy.wasm")
	require.NoError(t, err, "missing WASM modules, try 'mage test:unit' or 'mage test:generateModules'")

	ctx := t.Context()
	cache := wazero.NewCompilationCache()
	defer cache.Close(ctx)

	m, err := newWASMPlugin(ctx, cache, code)
	require.NoError(t, err)
	defer m.Close(ctx)

	tests := []struct {
		name string
		call func(t *testing.T) error
	}{
		{
			name: "analyze",
			call: func(t *testing.T) error {
				_, err := m.Analyze(t.Context(), analyzer.AnalysisInput{
					FilePath: "foo",
					Content:  strings.NewReader("bar"),
				})
				return err
			},
		},
		{
			name: "post scan",
			call: func(t *testing.T) error {
				_, err := m.PostScan(t.Context(), types.Results{})
				return err
			},
		},
	}

	free := m.free
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &freeRecorder{Function: free}
			m.free = recorder

			require.NoError(t, tt.call(t))

			// Both the input passed to the module and the result returned by it must be freed
			assert.Equal(t, 2, recorder.calls)
			assert.Empty(t, recorder.errors)
		})
	}
}
