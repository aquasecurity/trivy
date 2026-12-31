package parser

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/iamgo"
	"github.com/aquasecurity/trivy/internal/testutil"
)

func TestProperty_GetJsonBytes(t *testing.T) {
	tests := []struct {
		name     string
		filename string
		source   string
		expected string
	}{
		{
			name:     "yaml template",
			filename: "main.yaml",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Action:
              - 's3:GetObject'
            Resource: '*'
`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`,
		},
		{
			name:     "json template",
			filename: "main.json",
			source: `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "MyPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "Action": [
                "s3:GetObject"
              ],
              "Resource": "*"
            }
          ]
        }
      }
    }
  }
}`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"*"}]}`,
		},
		{
			name:     "json template with intrinsic functions",
			filename: "main.json",
			source: `{
  "Parameters": {
    "Action": {
      "Type": "String",
      "Default": "s3:PutObject"
    }
  },
  "Resources": {
    "MyBucket": {
      "Type": "AWS::S3::Bucket"
    },
    "MyPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": {
          "Statement": [
            {
              "Effect": "Allow",
              "Action": {"Ref": "Action"},
              "Resource": {"Fn::GetAtt": ["MyBucket", "Arn"]},
              "Condition": {"Bool": {"aws:SecureTransport": true}},
              "Sid": {"Fn::ImportValue": "SharedSid"}
            }
          ]
        }
      }
    }
  }
}`,
			// Fn::GetAtt is resolved to the logical ID of the resource.
			// Fn::ImportValue can't be resolved, so its argument is kept.
			// The statement has a Condition key, which is also the name of an intrinsic function,
			// but it is not a function call, because it has more than one key.
			expected: `{"Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"MyBucket","Condition":{"Bool":{"aws:SecureTransport":true}},"Sid":"SharedSid"}]}`,
		},
		{
			name:     "json template with unresolved functions",
			filename: "main.json",
			source: `{
  "Resources": {
    "MyPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": {
          "Statement": [
            {
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": [
                {"Fn::ImportValue": "BucketArn"},
                {"Fn::ImportValue": {"Ref": "UndefinedExport"}}
              ]
            }
          ]
        }
      }
    }
  }
}`,
			// A function that can't be resolved is written as a string, so iamgo accepts the document:
			// its argument if that is a string, otherwise the function encoded to JSON.
			expected: `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":["BucketArn","{\"Fn::ImportValue\":\"UndefinedExport\"}"]}]}`,
		},
		{
			name:     "json template on a single line",
			filename: "main.json",
			source:   `{"Resources": {"MyPolicy": {"Type": "AWS::IAM::Policy", "Properties": {"PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}}}}}`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
		},
		{
			name:     "json template with a string",
			filename: "main.json",
			source: `{
  "Resources": {
    "MyPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyDocument": "{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Action\": \"s3:GetObject\", \"Resource\": \"*\"}]}"
      }
    }
  }
}`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
		},
		{
			name:     "yaml template with a string",
			filename: "main.yaml",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument: '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}'
`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
		},
		{
			name:     "yaml template with a block scalar",
			filename: "main.yaml",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument: |
        {
          "Version": "2012-10-17",
          "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
          ]
        }
`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
		},
		{
			name:     "yaml template with a string from Fn::Sub",
			filename: "main.yaml",
			source: `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  MyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument: !Sub '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::my-bucket-${AWS::AccountId}/*"}]}'
`,
			expected: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::my-bucket-123456789012/*"}]}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fsys := testutil.CreateFS(map[string]string{
				tt.filename: tt.source,
			})
			fctx, err := New().ParseFile(t.Context(), fsys, tt.filename)
			require.NoError(t, err)

			res := fctx.GetResourceByLogicalID("MyPolicy")
			require.NotNil(t, res)

			got := res.GetProperty("PolicyDocument").GetJsonBytes()
			assert.JSONEq(t, tt.expected, string(got))

			_, err = iamgo.Parse(got)
			require.NoError(t, err)
		})
	}
}

func TestProperty_GetProperty_ConditionKey(t *testing.T) {
	source := `Resources:
  MyPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyDocument:
        Statement:
          - Sid: Test
            Effect: Allow
            Action: 's3:GetObject'
            Resource: '*'
            Condition:
              Bool:
                aws:SecureTransport: true
`
	fsys := testutil.CreateFS(map[string]string{"main.yaml": source})
	fctx, err := New().ParseFile(t.Context(), fsys, "main.yaml")
	require.NoError(t, err)

	res := fctx.GetResourceByLogicalID("MyPolicy")
	require.NotNil(t, res)

	statements := res.GetProperty("PolicyDocument.Statement").AsList()
	require.Len(t, statements, 1)

	// Condition is also the name of an intrinsic function, but the statement is not a call of it.
	assert.False(t, statements[0].isFunction())
	assert.Equal(t, "Test", statements[0].GetStringProperty("Sid").Value())
}
