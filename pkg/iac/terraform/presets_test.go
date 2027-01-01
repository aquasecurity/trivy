package terraform

import (
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
)

func Test_PostProcessValues_MarkedS3BucketName(t *testing.T) {
	// Regression test for https://github.com/aquasecurity/trivy/issues/12072:
	// postProcessValues panicked when an S3 bucket name was wrapped in sensitive()
	// because go-cty panics when a marked value is traversed.
	b := &Block{
		hclBlock: &hcl.Block{
			Type:   "resource",
			Labels: []string{"aws_s3_bucket", "mybucket"},
		},
	}

	input := map[string]cty.Value{"bucket": cty.StringVal("secret-name").Mark("sensitive")}
	out := postProcessValues(b, input)

	// The scan must complete without panicking.
	arn, ok := out["arn"]
	require.True(t, ok, "expected an arn to be produced")
	// go-cty panics when a marked value is traversed, so unmark before reading.
	unmarkedArn, _ := arn.Unmark()
	assert.Equal(t, "arn:aws:s3:::secret-name", unmarkedArn.AsString())
	// The mark must be re-applied to the derived ARN so downstream handling is unchanged.
	assert.True(t, arn.IsMarked(), "expected the arn to carry the sensitive mark")
}
