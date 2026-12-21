package emr

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
)

// Adapt adapts an EMR instance
func Adapt(cfFile parser.FileContext) emr.EMR {
	return emr.EMR{
		SecurityConfiguration: getSecurityConfigurations(cfFile),
	}
}
