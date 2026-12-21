package kms

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

func getKeys(ctx parser.FileContext) (keys []kms.Key) {
	for _, r := range ctx.GetResourcesByType("AWS::KMS::Key") {
		key := kms.Key{
			Metadata:        r.Metadata(),
			Usage:           r.GetStringProperty("KeyUsage", "ENCRYPT_DECRYPT"),
			RotationEnabled: r.GetBoolProperty("EnableKeyRotation"),
		}
		keys = append(keys, key)
	}
	return keys
}
