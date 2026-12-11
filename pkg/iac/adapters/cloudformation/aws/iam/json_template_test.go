package iam

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/iamgo"
	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/iam"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

// Policy documents are read from JSON templates in the same way as from YAML templates.
func TestAdapt_JSONTemplate(t *testing.T) {
	source := `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "MyPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyName": "TestPolicy",
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "Action": "*",
              "Resource": "*"
            }
          ]
        }
      }
    },
    "MyRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "RoleName": "TestRole",
        "Policies": [
          {
            "PolicyName": "TestRolePolicy",
            "PolicyDocument": {
              "Version": "2012-10-17",
              "Statement": [
                {
                  "Effect": "Allow",
                  "Action": ["sts:AssumeRole"]
                }
              ]
            }
          }
        ]
      }
    }
  }
}`

	fsys := testutil.CreateFS(map[string]string{
		"main.json": source,
	})
	fctx, err := parser.New().ParseFile(t.Context(), fsys, "main.json")
	require.NoError(t, err)

	expected := iam.IAM{
		Policies: []iam.Policy{
			{
				Name: types.StringTest("TestPolicy"),
				Document: iam.Document{
					Parsed: iamgo.NewPolicyBuilder().
						WithVersion("2012-10-17").
						WithStatement(
							iamgo.NewStatementBuilder().
								WithEffect("Allow").
								WithActions([]string{"*"}).
								WithResources([]string{"*"}).
								Build(),
						).
						Build(),
				},
			},
		},
		Roles: []iam.Role{
			{
				Name: types.StringTest("TestRole"),
				Policies: []iam.Policy{
					{
						Name: types.StringTest("TestRolePolicy"),
						Document: iam.Document{
							Parsed: iamgo.NewPolicyBuilder().
								WithVersion("2012-10-17").
								WithStatement(
									iamgo.NewStatementBuilder().
										WithEffect("Allow").
										WithActions([]string{"sts:AssumeRole"}).
										Build(),
								).
								Build(),
						},
					},
				},
			},
		},
	}
	testutil.AssertDefsecEqual(t, expected, Adapt(*fctx))
}
