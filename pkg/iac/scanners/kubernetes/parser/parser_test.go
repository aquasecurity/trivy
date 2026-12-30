package parser_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/iac/scanners/kubernetes/parser"
)

func TestParse(t *testing.T) {
	const filePath = "test.yaml"

	type lines struct {
		start int
		end   int
	}

	tests := []struct {
		name          string
		src           string
		expectedLines []lines
	}{
		{
			name:          "empty file",
			src:           "",
			expectedLines: nil,
		},
		{
			name: "single YAML without separator",
			src: `
apiVersion: v1
kind: Pod
`,
			expectedLines: []lines{{start: 2, end: 3}},
		},
		{
			name: "multiple YAML documents",
			src: `---
apiVersion: v1
kind: Pod
---
apiVersion: v1
kind: Service
`,
			expectedLines: []lines{{start: 2, end: 3}, {start: 5, end: 6}},
		},
		{
			name: "YAML with multiple empty blocks",
			src: `---

---
---
apiVersion: v1
kind: Pod
`,
			expectedLines: []lines{{start: 5, end: 6}},
		},
		{
			name:          "Windows line endings",
			src:           "---\r\napiVersion: v1\r\nkind: Pod\r\n",
			expectedLines: []lines{{start: 2, end: 3}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifests, err := parser.Parse(t.Context(), strings.NewReader(tt.src), filePath)
			require.NoError(t, err)
			require.Len(t, manifests, len(tt.expectedLines))

			for i, manifest := range manifests {
				require.NotNil(t, manifest.Content)
				require.Equal(t, tt.expectedLines[i].start, manifest.Content.StartLine)
				require.Equal(t, tt.expectedLines[i].end, manifest.Content.EndLine)
			}
		})
	}
}

func TestParse_List(t *testing.T) {
	type object struct {
		apiVersion any
		kind       any
		start      int
		end        int
	}

	tests := []struct {
		name     string
		src      string
		expected []object
	}{
		{
			name: "list after another document",
			src: `apiVersion: v1
kind: Namespace
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Pod
  - apiVersion: apps/v1
    kind: Deployment
`,
			expected: []object{
				{apiVersion: "v1", kind: "Namespace", start: 1, end: 2},
				{apiVersion: "v1", kind: "Pod", start: 7, end: 8},
				{apiVersion: "apps/v1", kind: "Deployment", start: 9, end: 10},
			},
		},
		{
			name: "typed list",
			src: `apiVersion: apps/v1
kind: DeploymentList
items:
  - metadata:
      name: first
  - apiVersion: apps/v1beta1
    kind: Deployment
`,
			expected: []object{
				{apiVersion: "apps/v1", kind: "Deployment", start: 4, end: 5},
				{apiVersion: "apps/v1beta1", kind: "Deployment", start: 6, end: 7},
			},
		},
		{
			name: "JSON list",
			src: `{
  "apiVersion": "v1",
  "kind": "PodList",
  "items": [
    {
      "metadata": {"name": "first"}
    },
    null
  ]
}`,
			expected: []object{
				{apiVersion: "v1", kind: "Pod", start: 5, end: 7},
			},
		},
		{
			name: "nested list",
			src: `apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: List
    items:
      - apiVersion: v1
        kind: Pod
`,
			expected: []object{
				{apiVersion: "v1", kind: "Pod", start: 7, end: 8},
			},
		},
		{
			name: "empty list",
			src: `apiVersion: v1
kind: List
items: []
`,
			expected: []object{
				{apiVersion: "v1", kind: "List", start: 1, end: 3},
			},
		},
		{
			name: "list of strings",
			src: `apiVersion: example.com/v1
kind: AllowList
items:
  - first
`,
			expected: []object{
				{apiVersion: "example.com/v1", kind: "AllowList", start: 1, end: 4},
			},
		},
		{
			name: "generic list with an untyped object",
			src: `apiVersion: v1
kind: List
items:
  - metadata:
      name: first
`,
			expected: []object{
				{start: 4, end: 5},
			},
		},
		{
			name: "list kind without items",
			src: `apiVersion: example.com/v1
kind: AllowList
spec: {}
`,
			expected: []object{
				{apiVersion: "example.com/v1", kind: "AllowList", start: 1, end: 3},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			manifests, err := parser.Parse(t.Context(), strings.NewReader(tt.src), "test.yaml")
			require.NoError(t, err)

			var got []object
			for _, manifest := range manifests {
				content := manifest.ToRego().(map[string]any)
				got = append(got, object{
					apiVersion: content["apiVersion"],
					kind:       content["kind"],
					start:      manifest.Content.StartLine,
					end:        manifest.Content.EndLine,
				})
			}
			require.Equal(t, tt.expected, got)
		})
	}
}
