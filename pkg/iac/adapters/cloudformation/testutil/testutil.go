package testutil

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

type adaptFn[T any] func(fctx parser.FileContext) T

func AdaptAndCompare[T any](t *testing.T, source string, expected any, fn adaptFn[T]) {
	AdaptFileAndCompare(t, "main.yaml", source, expected, fn)
}

func AdaptFileAndCompare[T any](t *testing.T, filename, source string, expected any, fn adaptFn[T]) {
	fsys := testutil.CreateFS(map[string]string{
		filename: source,
	})

	fctx, err := parser.New().ParseFile(t.Context(), fsys, filename)
	require.NoError(t, err)

	adapted := fn(*fctx)
	testutil.AssertDefsecEqual(t, expected, adapted)
}
