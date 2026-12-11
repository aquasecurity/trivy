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
			name: "complete",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SigningKey:
    Type: AWS::KMS::Key
    Properties:
      KeyUsage: SIGN_VERIFY
      EnableKeyRotation: true
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("SIGN_VERIFY"),
						RotationEnabled: types.BoolTest(true),
					},
				},
			},
		},
		{
			name: "defaults when omitted",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  DataKey:
    Type: AWS::KMS::Key
    Properties:
      Description: Key without rotation
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("ENCRYPT_DECRYPT"),
						RotationEnabled: types.BoolTest(false),
					},
				},
			},
		},
		{
			name: "explicitly disabled rotation",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  DataKey:
    Type: AWS::KMS::Key
    Properties:
      KeyUsage: ENCRYPT_DECRYPT
      EnableKeyRotation: false
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("ENCRYPT_DECRYPT"),
						RotationEnabled: types.BoolTest(false),
					},
				},
			},
		},
		{
			name: "empty",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  DataKey:
    Type: AWS::KMS::Key
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("ENCRYPT_DECRYPT"),
						RotationEnabled: types.BoolTest(false),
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
