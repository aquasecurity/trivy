package scanner

import (
	"context"
	"maps"
	"os"
	"path/filepath"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy-kubernetes/pkg/artifacts"
	"github.com/aquasecurity/trivy/pkg/log"
)

// FilterArtifacts excludes Kubernetes artifacts matching the Rego exclude policy.
func FilterArtifacts(ctx context.Context, artifactsData []*artifacts.Artifact, policyFile string) ([]*artifacts.Artifact, error) {
	if policyFile == "" {
		return artifactsData, nil
	}

	policyPath := filepath.ToSlash(filepath.Clean(policyFile))
	policy, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, xerrors.Errorf("unable to read the policy file: %w", err)
	}

	query, err := rego.New(
		rego.Query("data.trivy.exclude"),
		rego.Module("trivy.rego", string(policy)),
		rego.SetRegoVersion(ast.RegoV0),
	).PrepareForEval(ctx)
	if err != nil {
		return nil, xerrors.Errorf("unable to prepare for eval: %w", err)
	}

	filtered := make([]*artifacts.Artifact, 0, len(artifactsData))
	for _, artifact := range artifactsData {
		if artifact == nil {
			continue
		}
		excluded, err := evaluateArtifactPolicy(ctx, query, artifact)
		if err != nil {
			return nil, err
		}
		if excluded {
			log.DebugContext(ctx, "Excluded k8s artifact by policy",
				log.String("kind", artifact.Kind),
				log.String("namespace", artifact.Namespace),
				log.String("name", artifact.Name),
			)
			continue
		}
		filtered = append(filtered, artifact)
	}

	return filtered, nil
}

func evaluateArtifactPolicy(ctx context.Context, query rego.PreparedEvalQuery, artifact *artifacts.Artifact) (bool, error) {
	results, err := query.Eval(ctx, rego.EvalInput(artifactToRegoInput(artifact)))
	if err != nil {
		return false, xerrors.Errorf("unable to evaluate the policy: %w", err)
	}
	if len(results) == 0 {
		return false, nil
	}
	excluded, ok := results[0].Expressions[0].Value.(bool)
	if !ok {
		return false, xerrors.New("the policy must return boolean")
	}
	return excluded, nil
}

// artifactToRegoInput returns a shallow copy of RawResource enriched with missing
// top-level kind/metadata fields so policies can inspect standard K8s shapes uniformly.
func artifactToRegoInput(artifact *artifacts.Artifact) map[string]any {
	var input map[string]any
	if artifact.RawResource != nil {
		input = maps.Clone(artifact.RawResource)
	} else {
		input = make(map[string]any)
	}

	if _, ok := input["kind"]; !ok && artifact.Kind != "" {
		input["kind"] = artifact.Kind
	}

	if _, ok := input["metadata"]; !ok {
		metadata := make(map[string]any)
		if artifact.Name != "" {
			metadata["name"] = artifact.Name
		}
		if artifact.Namespace != "" {
			metadata["namespace"] = artifact.Namespace
		}
		if len(artifact.Labels) > 0 {
			metadata["labels"] = artifact.Labels
		}
		if len(metadata) > 0 {
			input["metadata"] = metadata
		}
	}

	return input
}
