package test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation"
)

// The KMS and EMR checks are run against CloudFormation resources.
func Test_cloudformation_scanning_kms_and_emr(t *testing.T) {
	cfScanner := cloudformation.New(rego.WithEmbeddedPolicies(true), rego.WithEmbeddedLibraries(true))

	results, err := cfScanner.ScanFS(t.Context(), os.DirFS("./examples/kms-emr"), ".")
	require.NoError(t, err)

	ids := []string{"AWS-0065", "AWS-0137", "AWS-0138", "AWS-0139"}
	failed := make(map[string][]string)
	for _, res := range results.GetFailed() {
		for _, id := range ids {
			if res.Rule().HasID(id) {
				failed[res.Range().GetFilename()] = append(failed[res.Range().GetFilename()], id)
			}
		}
	}

	assert.ElementsMatch(t, ids, failed["insecure.yaml"])
	assert.Empty(t, failed["secure.yaml"])
}
