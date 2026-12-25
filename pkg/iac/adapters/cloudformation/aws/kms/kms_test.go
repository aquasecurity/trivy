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
  MyKey:
    Type: AWS::KMS::Key
    Properties:
      KeyUsage: ENCRYPT_DECRYPT
      EnableKeyRotation: true
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("ENCRYPT_DECRYPT"),
						RotationEnabled: types.BoolTest(true),
					},
				},
			},
		},
		{
			name: "signing key",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyKey:
    Type: AWS::KMS::Key
    Properties:
      KeySpec: ECC_NIST_P256
      KeyUsage: SIGN_VERIFY
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("SIGN_VERIFY"),
						RotationEnabled: types.BoolTest(false),
					},
				},
			},
		},
		{
			name: "rotation from parameter",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  RotateKeys:
    Type: String
    Default: 'true'
Resources:
  MyKey:
    Type: AWS::KMS::Key
    Properties:
      EnableKeyRotation: !Ref RotateKeys
`,
			expected: kms.KMS{
				Keys: []kms.Key{
					{
						Usage:           types.StringTest("ENCRYPT_DECRYPT"),
						RotationEnabled: types.BoolTest(true),
					},
				},
			},
		},
		{
			name: "empty",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyKey:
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
