package test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation"
)

func Test_basic_cloudformation_scanning(t *testing.T) {
	cfScanner := cloudformation.New(rego.WithEmbeddedPolicies(true), rego.WithEmbeddedLibraries(true))

	results, err := cfScanner.ScanFS(t.Context(), os.DirFS("./examples/bucket"), ".")
	require.NoError(t, err)

	assert.NotEmpty(t, results.GetFailed())
}

func Test_cloudformation_scanning_has_expected_errors(t *testing.T) {
	cfScanner := cloudformation.New(rego.WithEmbeddedPolicies(true), rego.WithEmbeddedLibraries(true))

	results, err := cfScanner.ScanFS(t.Context(), os.DirFS("./examples/bucket"), ".")
	require.NoError(t, err)

	assert.NotEmpty(t, results.GetFailed())
}

// The same queue policy is defined in a JSON template, in a YAML template
// and as a JSON string in a YAML template. It must be read in every case.
func Test_cloudformation_scanning_policy_documents_in_json_and_yaml(t *testing.T) {
	cfScanner := cloudformation.New(rego.WithEmbeddedPolicies(true), rego.WithEmbeddedLibraries(true))

	results, err := cfScanner.ScanFS(t.Context(), os.DirFS("./examples/queue-policy"), ".")
	require.NoError(t, err)

	var files []string
	for _, res := range results.GetFailed() {
		if res.Rule().HasID("AWS-0097") {
			files = append(files, res.Range().GetFilename())
		}
	}
	assert.ElementsMatch(t, []string{"queue.json", "queue.yaml", "queue-string.yaml"}, files)
}
