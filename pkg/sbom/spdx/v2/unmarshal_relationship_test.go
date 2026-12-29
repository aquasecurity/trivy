package v2_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	spdxv2 "github.com/aquasecurity/trivy/pkg/sbom/spdx/v2"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestUnmarshalRelationships(t *testing.T) {
	const (
		parent = "SPDXRef-Package-parent"
		child  = "SPDXRef-Package-child"
	)
	parentDependsOnChild := map[string][]string{
		"parent": {"child@1.0.0"},
		"child":  nil,
	}
	noDependencies := map[string][]string{
		"parent": nil,
		"child":  nil,
	}

	tests := []struct {
		name          string
		relationships [][3]string
		want          map[string][]string
		wantRoot      string
	}{
		{
			name:          "DEPENDS_ON",
			relationships: [][3]string{{parent, "DEPENDS_ON", child}},
			want:          parentDependsOnChild,
		},
		{
			name:          "CONTAINS",
			relationships: [][3]string{{parent, "CONTAINS", child}},
			want:          parentDependsOnChild,
		},
		{
			name:          "DEPENDENCY_OF",
			relationships: [][3]string{{child, "DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "DEV_DEPENDENCY_OF",
			relationships: [][3]string{{child, "DEV_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "CONTAINED_BY",
			relationships: [][3]string{{child, "CONTAINED_BY", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "BUILD_DEPENDENCY_OF",
			relationships: [][3]string{{child, "BUILD_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "OPTIONAL_DEPENDENCY_OF",
			relationships: [][3]string{{child, "OPTIONAL_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "PROVIDED_DEPENDENCY_OF",
			relationships: [][3]string{{child, "PROVIDED_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "TEST_DEPENDENCY_OF",
			relationships: [][3]string{{child, "TEST_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "RUNTIME_DEPENDENCY_OF",
			relationships: [][3]string{{child, "RUNTIME_DEPENDENCY_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "PREREQUISITE_FOR",
			relationships: [][3]string{{child, "PREREQUISITE_FOR", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "OPTIONAL_COMPONENT_OF",
			relationships: [][3]string{{child, "OPTIONAL_COMPONENT_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "PACKAGE_OF",
			relationships: [][3]string{{child, "PACKAGE_OF", parent}},
			want:          parentDependsOnChild,
		},
		{
			name:          "HAS_PREREQUISITE",
			relationships: [][3]string{{parent, "HAS_PREREQUISITE", child}},
			want:          parentDependsOnChild,
		},
		{
			name:          "STATIC_LINK",
			relationships: [][3]string{{parent, "STATIC_LINK", child}},
			want:          parentDependsOnChild,
		},
		{
			name:          "DYNAMIC_LINK",
			relationships: [][3]string{{parent, "DYNAMIC_LINK", child}},
			want:          parentDependsOnChild,
		},
		{
			name: "CONTAINS and DEPENDENCY_OF for the same packages",
			relationships: [][3]string{
				{parent, "CONTAINS", child},
				{child, "DEPENDENCY_OF", parent},
			},
			want: parentDependsOnChild,
		},
		{
			name: "types that are not dependencies are ignored but packages are kept",
			relationships: [][3]string{
				{parent, "GENERATED_FROM", child},
				{parent, "OTHER", child},
			},
			want: noDependencies,
		},
		{
			name:          "root from DESCRIBES",
			relationships: [][3]string{{"SPDXRef-DOCUMENT", "DESCRIBES", parent}},
			want:          noDependencies,
			wantRoot:      "parent",
		},
		{
			name:          "root from DESCRIBED_BY",
			relationships: [][3]string{{parent, "DESCRIBED_BY", "SPDXRef-DOCUMENT"}},
			want:          noDependencies,
			wantRoot:      "parent",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var rels []string
			for _, r := range tt.relationships {
				rels = append(rels, fmt.Sprintf(
					`{"spdxElementId":%q,"relationshipType":%q,"relatedSpdxElement":%q}`, r[0], r[1], r[2]))
			}
			doc := fmt.Sprintf(`{
  "SPDXID": "SPDXRef-DOCUMENT",
  "spdxVersion": "SPDX-2.3",
  "packages": [%s, %s],
  "relationships": [%s]
}`, npmPackage("parent"), npmPackage("child"), strings.Join(rels, ","))

			var v spdxv2.SPDX
			require.NoError(t, json.Unmarshal([]byte(doc), &v))

			root := v.BOM.Root()
			if tt.wantRoot == "" {
				assert.Nil(t, root)
			} else if assert.NotNil(t, root) {
				assert.Equal(t, tt.wantRoot, root.Name)
			}

			var got types.SBOM
			require.NoError(t, sbomio.NewDecoder(v.BOM).Decode(t.Context(), &got))

			dependsOn := make(map[string][]string)
			for _, app := range got.Applications {
				for _, pkg := range app.Packages {
					dependsOn[pkg.Name] = pkg.DependsOn
				}
			}
			assert.Equal(t, tt.want, dependsOn)
		})
	}
}

func npmPackage(name string) string {
	return fmt.Sprintf(`{
  "SPDXID": "SPDXRef-Package-%[1]s",
  "name": %[1]q,
  "versionInfo": "1.0.0",
  "externalRefs": [{
    "referenceCategory": "PACKAGE-MANAGER",
    "referenceType": "purl",
    "referenceLocator": "pkg:npm/%[1]s@1.0.0"
  }]
}`, name)
}
