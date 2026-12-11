package kms

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

// Adapt adapts a CloudFormation KMS instance.
func Adapt(cfFile parser.FileContext) kms.KMS {
	return kms.KMS{
		Keys: getKeys(cfFile),
	}
}

func getKeys(cfFile parser.FileContext) (keys []kms.Key) {
	for _, r := range cfFile.GetResourcesByType("AWS::KMS::Key") {
		keys = append(keys, kms.Key{
			Metadata:        r.Metadata(),
			Usage:           r.GetStringProperty("KeyUsage", "ENCRYPT_DECRYPT"),
			RotationEnabled: r.GetBoolProperty("EnableKeyRotation"),
		})
	}
	return keys
}
