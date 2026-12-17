package kms

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

// cf. https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-kms-key.html
const defaultKeyUsage = "ENCRYPT_DECRYPT"

func getKeys(ctx parser.FileContext) []kms.Key {
	var keys []kms.Key
	for _, r := range ctx.GetResourcesByType("AWS::KMS::Key") {
		keys = append(keys, kms.Key{
			Metadata:        r.Metadata(),
			Usage:           r.GetStringProperty("KeyUsage", defaultKeyUsage),
			RotationEnabled: r.GetBoolProperty("EnableKeyRotation"),
		})
	}
	return keys
}
