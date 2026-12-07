package emr

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	cftestutil "github.com/aquasecurity/trivy/pkg/iac/adapters/cloudformation/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func TestAdapt(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected emr.EMR
	}{
		{
			name: "security configuration without the configuration",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MySecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
    Properties:
      Name: my-security-configuration
`,
			expected: emr.EMR{
				SecurityConfiguration: []emr.SecurityConfiguration{
					{
						Name: types.StringTest("my-security-configuration"),
					},
				},
			},
		},
		{
			name: "empty",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MySecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
`,
			expected: emr.EMR{
				SecurityConfiguration: []emr.SecurityConfiguration{{}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cftestutil.AdaptAndCompare(t, tt.source, tt.expected, Adapt)
		})
	}
}

// The configuration is compared as JSON, because the order of its keys is not fixed.
func TestAdapt_SecurityConfiguration(t *testing.T) {
	source := `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MySecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
    Properties:
      Name: my-security-configuration
      SecurityConfiguration:
        EncryptionConfiguration:
          EnableInTransitEncryption: false
          EnableAtRestEncryption: true
          AtRestEncryptionConfiguration:
            S3EncryptionConfiguration:
              EncryptionMode: SSE-S3
            LocalDiskEncryptionConfiguration:
              EncryptionKeyProviderType: AwsKms
              AwsKmsKey: arn:aws:kms:us-east-1:123456789012:key/test
`
	fsys := testutil.CreateFS(map[string]string{
		"main.yaml": source,
	})
	fctx, err := parser.New().ParseFile(t.Context(), fsys, "main.yaml")
	require.NoError(t, err)

	adapted := Adapt(*fctx)
	require.Len(t, adapted.SecurityConfiguration, 1)

	config := adapted.SecurityConfiguration[0]
	assert.Equal(t, "my-security-configuration", config.Name.Value())
	assert.JSONEq(t, `{
  "EncryptionConfiguration": {
    "EnableInTransitEncryption": false,
    "EnableAtRestEncryption": true,
    "AtRestEncryptionConfiguration": {
      "S3EncryptionConfiguration": {
        "EncryptionMode": "SSE-S3"
      },
      "LocalDiskEncryptionConfiguration": {
        "EncryptionKeyProviderType": "AwsKms",
        "AwsKmsKey": "arn:aws:kms:us-east-1:123456789012:key/test"
      }
    }
  }
}`, config.Configuration.Value())
}
