package test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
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

func Test_cloudformation_kms_and_emr_checks(t *testing.T) {
	cfScanner := cloudformation.New(rego.WithEmbeddedPolicies(true), rego.WithEmbeddedLibraries(true))

	t.Run("insecure kms key and emr security configuration trigger checks", func(t *testing.T) {
		fsys := testutil.CreateFS(map[string]string{
			"template.yaml": `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  DataKey:
    Type: AWS::KMS::Key
    Properties:
      Description: Key without rotation
  EmrSecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
    Properties:
      Name: emr-no-encryption
      SecurityConfiguration:
        EncryptionConfiguration:
          EnableInTransitEncryption: false
          EnableAtRestEncryption: false
          AtRestEncryptionConfiguration:
            LocalDiskEncryptionConfiguration:
              EncryptionKeyProviderType: ""
`,
		})

		results, err := cfScanner.ScanFS(t.Context(), fsys, ".")
		require.NoError(t, err)

		var failedIDs []string
		for _, res := range results.GetFailed() {
			failedIDs = append(failedIDs, res.Rule().ID)
		}

		assert.ElementsMatch(t, []string{"AWS-0065", "AWS-0137", "AWS-0138", "AWS-0139"}, failedIDs)
	})

	t.Run("compliant kms key and emr security configuration pass checks", func(t *testing.T) {
		fsys := testutil.CreateFS(map[string]string{
			"template.yaml": `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  DataKey:
    Type: AWS::KMS::Key
    Properties:
      EnableKeyRotation: true
  EmrSecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
    Properties:
      Name: emr-encrypted
      SecurityConfiguration:
        EncryptionConfiguration:
          EnableInTransitEncryption: true
          EnableAtRestEncryption: true
          AtRestEncryptionConfiguration:
            LocalDiskEncryptionConfiguration:
              EncryptionKeyProviderType: AwsKms
`,
		})

		results, err := cfScanner.ScanFS(t.Context(), fsys, ".")
		require.NoError(t, err)

		assert.Empty(t, results.GetFailed())
	})
}
