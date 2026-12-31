package kms

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
	"github.com/aquasecurity/trivy/pkg/iac/adapters/terraform/tftestutil"
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func Test_adaptKey(t *testing.T) {
	tests := []struct {
		name      string
		terraform string
		expected  kms.Key
	}{
		{
			name: "configured",
			terraform: `
			resource "aws_kms_key" "example" {
				enable_key_rotation = true
				key_usage = "SIGN_VERIFY"
				customer_master_key_spec = "ECC_NIST_P256"
			}
`,
			expected: kms.Key{
				Usage:           iacTypes.StringTest(kms.KeyUsageSignAndVerify),
				Spec:            iacTypes.StringTest("ECC_NIST_P256"),
				Origin:          iacTypes.StringTest(kms.KeyOriginAWSKMS),
				RotationEnabled: iacTypes.BoolTest(true),
			},
		},
		{
			name: "defaults",
			terraform: `
			resource "aws_kms_key" "example" {
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSKMS),
			},
		},
		{
			name: "hmac key",
			terraform: `
			resource "aws_kms_key" "example" {
				key_usage = "GENERATE_VERIFY_MAC"
				customer_master_key_spec = "HMAC_256"
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest("GENERATE_VERIFY_MAC"),
				Spec:   iacTypes.StringTest("HMAC_256"),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSKMS),
			},
		},
		{
			name: "key in a CloudHSM key store",
			terraform: `
			resource "aws_kms_key" "example" {
				custom_key_store_id = "cks-1234567890abcdef0"
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSCloudHSM),
			},
		},
		{
			name: "key in an external key store",
			terraform: `
			resource "aws_kms_key" "example" {
				custom_key_store_id = "cks-1234567890abcdef0"
				xks_key_id = "bb8562717f809024"
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginExternalKeyStore),
			},
		},
		{
			name: "key store from a reference",
			terraform: `
			resource "aws_kms_custom_key_store" "example" {
				custom_key_store_name = "example"
			}

			resource "aws_kms_key" "example" {
				custom_key_store_id = aws_kms_custom_key_store.example.id
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSCloudHSM),
			},
		},
		{
			name: "null and empty key store attributes",
			terraform: `
			resource "aws_kms_key" "example" {
				custom_key_store_id = ""
				xks_key_id = null
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSKMS),
			},
		},
		{
			name: "key store from a variable that is null",
			terraform: `
			variable "key_store_id" {
				default = null
			}

			resource "aws_kms_key" "example" {
				custom_key_store_id = var.key_store_id
			}
`,
			expected: kms.Key{
				Usage:  iacTypes.StringTest(kms.KeyUsageEncryptDecrypt),
				Spec:   iacTypes.StringTest(kms.KeySpecSymmetricDefault),
				Origin: iacTypes.StringTest(kms.KeyOriginAWSKMS),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			modules := tftestutil.CreateModulesFromSource(t, test.terraform, ".tf")
			adapted := adaptKey(modules.GetResourcesByType("aws_kms_key")[0])
			testutil.AssertDefsecEqual(t, test.expected, adapted)
		})
	}
}

func TestLines(t *testing.T) {
	src := `
	resource "aws_kms_key" "example" {
		enable_key_rotation = true
		key_usage = SIGN_VERIFY
		customer_master_key_spec = "ECC_NIST_P256"
		custom_key_store_id = "cks-1234567890abcdef0"
	}`

	modules := tftestutil.CreateModulesFromSource(t, src, ".tf")
	adapted := Adapt(modules)

	require.Len(t, adapted.Keys, 1)
	key := adapted.Keys[0]

	assert.Equal(t, 2, key.Metadata.Range().GetStartLine())
	assert.Equal(t, 7, key.Metadata.Range().GetEndLine())

	assert.Equal(t, 3, key.RotationEnabled.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 3, key.RotationEnabled.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 4, key.Usage.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 4, key.Usage.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 5, key.Spec.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 5, key.Spec.GetMetadata().Range().GetEndLine())

	assert.Equal(t, 6, key.Origin.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 6, key.Origin.GetMetadata().Range().GetEndLine())
}

func TestLines_DefaultOrigin(t *testing.T) {
	src := `
	resource "aws_kms_key" "example" {
		enable_key_rotation = true
	}`

	modules := tftestutil.CreateModulesFromSource(t, src, ".tf")
	adapted := Adapt(modules)

	require.Len(t, adapted.Keys, 1)
	key := adapted.Keys[0]

	assert.Equal(t, 2, key.Origin.GetMetadata().Range().GetStartLine())
	assert.Equal(t, 4, key.Origin.GetMetadata().Range().GetEndLine())
	assert.True(t, key.Origin.GetMetadata().IsDefault())
}
