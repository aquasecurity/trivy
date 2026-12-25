package emr

import (
	"testing"

	"github.com/aquasecurity/trivy/pkg/iac/adapters/cloudformation/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func TestAdapt(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected emr.EMR
	}{
		{
			name: "complete",
			source: `AWSTemplateFormatVersion: '2010-09-09'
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
`,
			expected: emr.EMR{
				SecurityConfiguration: []emr.SecurityConfiguration{
					{
						Name:          types.StringTest("my-security-configuration"),
						Configuration: types.StringTest(`{"EncryptionConfiguration":{"AtRestEncryptionConfiguration":{"LocalDiskEncryptionConfiguration":{"AwsKmsKey":"arn:aws:kms:us-east-1:123456789012:key/test","EncryptionKeyProviderType":"AwsKms"},"S3EncryptionConfiguration":{"EncryptionMode":"SSE-S3"}},"EnableAtRestEncryption":true,"EnableInTransitEncryption":false}}`),
					},
				},
			},
		},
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
			testutil.AdaptAndCompare(t, tt.source, tt.expected, Adapt)
		})
	}
}
