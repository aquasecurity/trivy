package scanner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy-kubernetes/pkg/artifacts"
	"github.com/aquasecurity/trivy/pkg/flag"
)

func TestFilterArtifacts(t *testing.T) {
	deployZeroReplicas := &artifacts.Artifact{
		Namespace: "default",
		Kind:      "Deployment",
		Name:      "scaled-down",
		Images:    []string{"alpine:3.14.1"},
		RawResource: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "scaled-down",
				"namespace": "default",
			},
			"spec": map[string]any{
				"replicas": 0,
			},
		},
	}
	deployRunning := &artifacts.Artifact{
		Namespace: "default",
		Kind:      "Deployment",
		Name:      "active",
		Images:    []string{"nginx:1.25"},
		RawResource: map[string]any{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata": map[string]any{
				"name":      "active",
				"namespace": "default",
			},
			"spec": map[string]any{
				"replicas": 2,
			},
		},
	}
	syntheticNode := &artifacts.Artifact{
		Namespace: "kube-system",
		Kind:      "NodeComponents",
		Name:      "aks-nodepool-123",
		Labels: map[string]string{
			"env": "staging",
		},
	}

	writePolicy := func(t *testing.T, content string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "exclude.rego")
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
		return p
	}

	t.Run("empty policy path keeps all artifacts", func(t *testing.T) {
		in := []*artifacts.Artifact{deployZeroReplicas, deployRunning}
		got, err := FilterArtifacts(t.Context(), in, "")
		require.NoError(t, err)
		assert.Equal(t, in, got)
	})

	t.Run("rego v1 policy excludes zero replica deployments", func(t *testing.T) {
		policyFile := writePolicy(t, `package trivy

import rego.v1

default exclude := false

exclude if {
	input.kind == "Deployment"
	input.spec.replicas == 0
}
`)
		got, err := FilterArtifacts(t.Context(), []*artifacts.Artifact{deployZeroReplicas, deployRunning}, policyFile)
		require.NoError(t, err)
		assert.Equal(t, []*artifacts.Artifact{deployRunning}, got)
	})

	t.Run("rego v0 policy without default keeps unmatched and filters matched metadata", func(t *testing.T) {
		policyFile := writePolicy(t, `package trivy

exclude {
	input.kind == "NodeComponents"
	input.metadata.labels.env == "staging"
}
`)
		got, err := FilterArtifacts(t.Context(), []*artifacts.Artifact{deployRunning, syntheticNode}, policyFile)
		require.NoError(t, err)
		assert.Equal(t, []*artifacts.Artifact{deployRunning}, got)
	})

	t.Run("missing policy file returns error", func(t *testing.T) {
		_, err := FilterArtifacts(t.Context(), []*artifacts.Artifact{deployRunning}, filepath.Join(t.TempDir(), "missing.rego"))
		require.ErrorContains(t, err, "unable to read the policy file")
	})

	t.Run("non-boolean rule returns error", func(t *testing.T) {
		policyFile := writePolicy(t, `package trivy

exclude := "yes"
`)
		_, err := FilterArtifacts(t.Context(), []*artifacts.Artifact{deployRunning}, policyFile)
		require.ErrorContains(t, err, "the policy must return boolean")
	})

	t.Run("Scanner.Scan applies ExcludePolicy before CycloneDX BOM generation", func(t *testing.T) {
		policyFile := writePolicy(t, `package trivy

import rego.v1

default exclude := false

exclude if {
	input.kind == "NodeComponents"
}
`)
		s := Scanner{
			cluster: "test-cluster",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{Format: "cyclonedx"},
				K8sOptions:    flag.K8sOptions{ExcludePolicy: policyFile},
			},
		}
		rpt, err := s.Scan(t.Context(), []*artifacts.Artifact{syntheticNode})
		require.NoError(t, err)
		require.NotNil(t, rpt.BOM)
		assert.Empty(t, rpt.BOM.Components())

		// The excluded node still identifies the distribution of the retained cluster.
		cluster := &artifacts.Artifact{
			Kind: "Cluster",
			Name: "k8s.io/kubernetes",
			RawResource: map[string]any{
				"name":    "k8s.io/kubernetes",
				"version": "1.24.10-hotfix.20221110",
			},
		}
		rpt, err = s.Scan(t.Context(), []*artifacts.Artifact{cluster, syntheticNode})
		require.NoError(t, err)
		require.NotNil(t, rpt.BOM)
		require.Len(t, rpt.BOM.Components(), 1)
		root := rpt.BOM.Root()
		require.NotNil(t, root)
		require.NotNil(t, root.PkgIdentifier.PURL)
		assert.Equal(t, "aks", root.PkgIdentifier.PURL.Namespace)
	})
}
