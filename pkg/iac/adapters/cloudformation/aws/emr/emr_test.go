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
			name: "configured",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
    Properties:
      Name: emr-no-encryption
      SecurityConfiguration:
        EncryptionConfiguration:
          EnableInTransitEncryption: false
`,
			expected: emr.EMR{
				SecurityConfiguration: []emr.SecurityConfiguration{
					{
						Name:          types.StringTest("emr-no-encryption"),
						Configuration: types.StringTest(`{"EncryptionConfiguration":{"EnableInTransitEncryption":false}}`),
					},
				},
			},
		},
		{
			name: "empty",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  SecurityConfiguration:
    Type: AWS::EMR::SecurityConfiguration
`,
			expected: emr.EMR{
				SecurityConfiguration: []emr.SecurityConfiguration{
					{},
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
