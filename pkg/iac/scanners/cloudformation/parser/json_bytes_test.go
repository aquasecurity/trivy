package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetJsonBytes_PolicyDocument(t *testing.T) {
	tests := []struct {
		name     string
		fileName string
		source   string
		expected string
	}{
		{
			name:     "yaml object",
			fileName: "cf.yaml",
			source: `Resources:
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "sqs:*"
            Resource: "*"
`,
			expected: `{"Statement":[{"Action":"sqs:*","Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}`,
		},
		{
			name:     "json object",
			fileName: "cf.json",
			source: `{
  "Resources": {
    "Policy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {"Effect": "Allow", "Action": "sqs:*", "Resource": "*"}
          ]
        }
      }
    }
  }
}`,
			expected: `{"Statement":[{"Action":"sqs:*","Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}`,
		},
		{
			name:     "yaml string",
			fileName: "cf.yaml",
			source: `Resources:
  Policy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument: '{"Version": "2012-10-17"}'
`,
			expected: `{"Version": "2012-10-17"}`,
		},
		{
			name:     "json string",
			fileName: "cf.json",
			source: `{
  "Resources": {
    "Policy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": "{\"Version\": \"2012-10-17\"}"
      }
    }
  }
}`,
			expected: `{"Version": "2012-10-17"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, err := parseFile(t, tt.source, tt.fileName)
			require.NoError(t, err)
			require.Len(t, files, 1)

			resources := files[0].GetResourcesByType("AWS::IAM::Policy")
			require.Len(t, resources, 1)
			doc := resources[0].GetProperty("PolicyDocument")
			require.NotNil(t, doc)

			assert.JSONEq(t, tt.expected, string(doc.GetJsonBytes()))
		})
	}
}
