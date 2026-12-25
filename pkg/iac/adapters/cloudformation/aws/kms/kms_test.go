package kms

import (
	"testing"

	"github.com/aquasecurity/trivy/pkg/iac/adapters/cloudformation/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func TestAdapt(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected kms.KMS
	}{
		{
			name: "configured",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Key:
    Type: AWS::KMS::Key
    Properties:
      KeyUsage: SIGN_VERIFY
      EnableKeyRotation: true
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest(kms.KeyUsageSignAndVerify),
						RotationEnabled: types.BoolTest(true),
					},
				},
			},
		},
		{
			name: "defaults",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  Key:
    Type: AWS::KMS::Key
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage: types.StringTest("ENCRYPT_DECRYPT"),
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testutil.AdaptAndCompare(t, tt.source, tt.expected, Adapt)
		})
	}
}
