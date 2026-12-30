package cloudtrail

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/adapters/terraform/tftestutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/cloudtrail"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func Test_adaptTrail(t *testing.T) {
	tests := []struct {
		name      string
		terraform string
		expected  cloudtrail.Trail
	}{
		{
			name: "configured",
			terraform: `
			resource "aws_cloudtrail" "example" {
				name = "example"
				is_multi_region_trail = true
			  
				enable_log_file_validation = true
				kms_key_id = "kms-key"
				s3_bucket_name = "abcdefgh"
				cloud_watch_logs_group_arn = "abc"
				enable_logging = false
			}
`,
			expected: cloudtrail.Trail{
				Name:                      iacTypes.StringTest("example"),
				EnableLogFileValidation:   iacTypes.BoolTest(true),
				IsMultiRegion:             iacTypes.BoolTest(true),
				KMSKeyID:                  iacTypes.StringTest("kms-key"),
				CloudWatchLogsLogGroupArn: iacTypes.StringTest("abc"),
				BucketName:                iacTypes.StringTest("abcdefgh"),
			},
		},
		{
			name: "defaults",
			terraform: `
			resource "aws_cloudtrail" "example" {
			}
`,
			expected: cloudtrail.Trail{
				IsLogging: iacTypes.BoolTest(true),
			},
		},
		{
			name: "event selectors",
			terraform: `
			resource "aws_cloudtrail" "example" {
				event_selector {
					data_resource {
						type   = "AWS::S3::Object"
						values = ["arn:aws:s3:::my-bucket/"]
					}
				}
				event_selector {
					read_write_type = "WriteOnly"
					data_resource {
						type   = "AWS::Lambda::Function"
						values = ["arn:aws:lambda"]
					}
				}
			}
`,
			expected: cloudtrail.Trail{
				IsLogging: iacTypes.BoolTest(true),
				EventSelectors: []cloudtrail.EventSelector{
					{
						ReadWriteType: iacTypes.StringTest("All"),
						DataResources: []cloudtrail.DataResource{
							{
								Type: iacTypes.StringTest("AWS::S3::Object"),
								Values: []iacTypes.StringValue{
									iacTypes.StringTest("arn:aws:s3:::my-bucket/"),
								},
							},
						},
					},
					{
						ReadWriteType: iacTypes.StringTest("WriteOnly"),
						DataResources: []cloudtrail.DataResource{
							{
								Type: iacTypes.StringTest("AWS::Lambda::Function"),
								Values: []iacTypes.StringValue{
									iacTypes.StringTest("arn:aws:lambda"),
								},
							},
						},
					},
				},
			},
		},
		{
			name: "advanced event selectors",
			terraform: `
			resource "aws_cloudtrail" "example" {
				advanced_event_selector {
					name = "Log S3 object events"

					field_selector {
						field  = "eventCategory"
						equals = ["Data"]
					}

					field_selector {
						field          = "resources.type"
						equals         = ["AWS::S3::Object"]
						not_equals     = ["AWS::Lambda::Function"]
						starts_with    = ["arn:aws:s3:::my-bucket/"]
						not_starts_with = ["arn:aws:s3:::my-bucket/tmp/"]
						ends_with      = [".log"]
						not_ends_with  = [".tmp"]
					}
				}

				advanced_event_selector {
					field_selector {
						field  = "readOnly"
						equals = ["false"]
					}
				}
			}
`,
			expected: cloudtrail.Trail{
				IsLogging: iacTypes.BoolTest(true),
				AdvancedEventSelectors: []cloudtrail.AdvancedEventSelector{
					{
						Name: iacTypes.StringTest("Log S3 object events"),
						FieldSelectors: []cloudtrail.AdvancedFieldSelector{
							{
								Field: iacTypes.StringTest("eventCategory"),
								Equals: []iacTypes.StringValue{
									iacTypes.StringTest("Data"),
								},
							},
							{
								Field: iacTypes.StringTest("resources.type"),
								Equals: []iacTypes.StringValue{
									iacTypes.StringTest("AWS::S3::Object"),
								},
								NotEquals: []iacTypes.StringValue{
									iacTypes.StringTest("AWS::Lambda::Function"),
								},
								StartsWith: []iacTypes.StringValue{
									iacTypes.StringTest("arn:aws:s3:::my-bucket/"),
								},
								NotStartsWith: []iacTypes.StringValue{
									iacTypes.StringTest("arn:aws:s3:::my-bucket/tmp/"),
								},
								EndsWith: []iacTypes.StringValue{
									iacTypes.StringTest(".log"),
								},
								NotEndsWith: []iacTypes.StringValue{
									iacTypes.StringTest(".tmp"),
								},
							},
						},
					},
					{
						FieldSelectors: []cloudtrail.AdvancedFieldSelector{
							{
								Field: iacTypes.StringTest("readOnly"),
								Equals: []iacTypes.StringValue{
									iacTypes.StringTest("false"),
								},
							},
						},
					},
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			modules := tftestutil.CreateModulesFromSource(t, test.terraform, ".tf")
			adapted := adaptTrail(modules.GetBlocks()[0])
			testutil.AssertDefsecEqual(t, test.expected, adapted)
		})
	}
}

func TestLines(t *testing.T) {
	src := `
	resource "aws_cloudtrail" "example" {
		name = "example"
		is_multi_region_trail = true
	  
		enable_log_file_validation = true
		kms_key_id = "kms-key"
	}`

	modules := tftestutil.CreateModulesFromSource(t, src, ".tf")
	adapted := Adapt(modules)

	require.Len(t, adapted.Trails, 1)
	trail := adapted.Trails[0]

	assert.Equal(t, 2, trail.Metadata.Range().GetStartLine())
	assert.Equal(t, 8, trail.Metadata.Range().GetEndLine())

	assert.Equal(t, 3, trail.Name.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 3, trail.Name.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 4, trail.IsMultiRegion.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 4, trail.IsMultiRegion.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 6, trail.EnableLogFileValidation.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 6, trail.EnableLogFileValidation.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 7, trail.KMSKeyID.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 7, trail.KMSKeyID.GetMetadata().Range().GetEndLine())
}
