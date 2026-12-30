package cloudtrail

import (
	"testing"

	"github.com/aquasecurity/trivy/pkg/iac/adapters/cloudformation/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/cloudtrail"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func TestAdapt(t *testing.T) {
	tests := []struct {
		name     string
		source   string
		expected cloudtrail.CloudTrail
	}{
		{
			name: "complete",
			source: `AWSTemplateFormatVersion: 2010-09-09
Resources:
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      S3BucketName: MyBucket
      IsLogging: true
      TrailName: MyTrail
      EnableLogFileValidation: true
      IsMultiRegionTrail: true
      CloudWatchLogsLogGroupArn: cw-arn
      KmsKeyId: my-kms-key
`,
			expected: cloudtrail.CloudTrail{
				Trails: []cloudtrail.Trail{
					{
						Name:                      types.StringTest("MyTrail"),
						BucketName:                types.StringTest("MyBucket"),
						IsLogging:                 types.BoolTest(true),
						IsMultiRegion:             types.BoolTest(true),
						EnableLogFileValidation:   types.BoolTest(true),
						CloudWatchLogsLogGroupArn: types.StringTest("cw-arn"),
						KMSKeyID:                  types.StringTest("my-kms-key"),
					},
				},
			},
		},
		{
			name: "empty",
			source: `AWSTemplateFormatVersion: 2010-09-09
Resources:
  Trail:
    Type: AWS::CloudTrail::Trail
  `,
			expected: cloudtrail.CloudTrail{
				Trails: []cloudtrail.Trail{{}},
			},
		},
		{
			name: "event selectors",
			source: `AWSTemplateFormatVersion: 2010-09-09
Resources:
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      S3BucketName: MyBucket
      IsLogging: true
      EventSelectors:
        - DataResources:
            - Type: AWS::S3::Object
              Values:
                - arn:aws:s3:::my-bucket/
        - ReadWriteType: WriteOnly
          DataResources:
            - Type: AWS::Lambda::Function
              Values:
                - arn:aws:lambda
`,
			expected: cloudtrail.CloudTrail{
				Trails: []cloudtrail.Trail{
					{
						BucketName: types.StringTest("MyBucket"),
						IsLogging:  types.BoolTest(true),
						EventSelectors: []cloudtrail.EventSelector{
							{
								ReadWriteType: types.StringTest("All"),
								DataResources: []cloudtrail.DataResource{
									{
										Type: types.StringTest("AWS::S3::Object"),
										Values: []types.StringValue{
											types.StringTest("arn:aws:s3:::my-bucket/"),
										},
									},
								},
							},
							{
								ReadWriteType: types.StringTest("WriteOnly"),
								DataResources: []cloudtrail.DataResource{
									{
										Type: types.StringTest("AWS::Lambda::Function"),
										Values: []types.StringValue{
											types.StringTest("arn:aws:lambda"),
										},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "advanced event selectors",
			source: `AWSTemplateFormatVersion: 2010-09-09
Resources:
  Trail:
    Type: AWS::CloudTrail::Trail
    Properties:
      S3BucketName: MyBucket
      IsLogging: true
      AdvancedEventSelectors:
        - Name: Log S3 object events
          FieldSelectors:
            - Field: eventCategory
              Equals:
                - Data
            - Field: resources.type
              Equals:
                - AWS::S3::Object
              NotEquals:
                - AWS::Lambda::Function
              StartsWith:
                - arn:aws:s3:::my-bucket/
              NotStartsWith:
                - arn:aws:s3:::my-bucket/tmp/
              EndsWith:
                - .log
              NotEndsWith:
                - .tmp
        - FieldSelectors:
            - Field: readOnly
              Equals:
                - "false"
`,
			expected: cloudtrail.CloudTrail{
				Trails: []cloudtrail.Trail{
					{
						BucketName: types.StringTest("MyBucket"),
						IsLogging:  types.BoolTest(true),
						AdvancedEventSelectors: []cloudtrail.AdvancedEventSelector{
							{
								Name: types.StringTest("Log S3 object events"),
								FieldSelectors: []cloudtrail.AdvancedFieldSelector{
									{
										Field: types.StringTest("eventCategory"),
										Equals: []types.StringValue{
											types.StringTest("Data"),
										},
									},
									{
										Field: types.StringTest("resources.type"),
										Equals: []types.StringValue{
											types.StringTest("AWS::S3::Object"),
										},
										NotEquals: []types.StringValue{
											types.StringTest("AWS::Lambda::Function"),
										},
										StartsWith: []types.StringValue{
											types.StringTest("arn:aws:s3:::my-bucket/"),
										},
										NotStartsWith: []types.StringValue{
											types.StringTest("arn:aws:s3:::my-bucket/tmp/"),
										},
										EndsWith: []types.StringValue{
											types.StringTest(".log"),
										},
										NotEndsWith: []types.StringValue{
											types.StringTest(".tmp"),
										},
									},
								},
							},
							{
								FieldSelectors: []cloudtrail.AdvancedFieldSelector{
									{
										Field: types.StringTest("readOnly"),
										Equals: []types.StringValue{
											types.StringTest("false"),
										},
									},
								},
							},
						},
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
