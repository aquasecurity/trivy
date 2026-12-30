package kms

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/terraform"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func Adapt(modules terraform.Modules) kms.KMS {
	return kms.KMS{
		Keys: adaptKeys(modules),
	}
}

func adaptKeys(modules terraform.Modules) []kms.Key {
	var keys []kms.Key
	for _, module := range modules {
		for _, resource := range module.GetResourcesByType("aws_kms_key") {
			keys = append(keys, adaptKey(resource))
		}
	}
	return keys
}

func adaptKey(resource *terraform.Block) kms.Key {
	usageAttr := resource.GetAttribute("key_usage")
	usageVal := usageAttr.AsStringValueOrDefault("ENCRYPT_DECRYPT", resource)

	enableKeyRotationAttr := resource.GetAttribute("enable_key_rotation")
	enableKeyRotationVal := enableKeyRotationAttr.AsBoolValueOrDefault(false, resource)

	keySpecAttr := resource.GetAttribute("customer_master_key_spec")
	keySpecVal := keySpecAttr.AsStringValueOrDefault("SYMMETRIC_DEFAULT", resource)

	originVal := iacTypes.StringDefault("AWS_KMS", resource.GetMetadata())
	if attr := resource.GetAttribute("xks_key_id"); attr.IsNotNil() {
		originVal = iacTypes.String("EXTERNAL_KEY_STORE", attr.GetMetadata())
	} else if attr := resource.GetAttribute("custom_key_store_id"); attr.IsNotNil() {
		originVal = iacTypes.String("AWS_CLOUDHSM", attr.GetMetadata())
	}

	return kms.Key{
		Metadata:        resource.GetMetadata(),
		Usage:           usageVal,
		KeySpec:         keySpecVal,
		Origin:          originVal,
		RotationEnabled: enableKeyRotationVal,
	}
}
