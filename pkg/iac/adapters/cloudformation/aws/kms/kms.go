package kms

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/kms"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

// Adapt adapts KMS resources
func Adapt(cfFile parser.FileContext) kms.KMS {
	return kms.KMS{
		Keys: getKeys(cfFile),
	}
}
