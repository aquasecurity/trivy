package emr

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	"github.com/aquasecurity/trivy/pkg/iac/types"
)

func getSecurityConfigurations(ctx parser.FileContext) (configurations []emr.SecurityConfiguration) {
	for _, r := range ctx.GetResourcesByType("AWS::EMR::SecurityConfiguration") {
		config := emr.SecurityConfiguration{
			Metadata: r.Metadata(),
			Name:     r.GetStringProperty("Name"),
		}
		if prop := r.GetProperty("SecurityConfiguration"); prop != nil {
			config.Configuration = types.String(prop.GetJsonBytesAsString(), prop.Metadata())
		}
		configurations = append(configurations, config)
	}
	return configurations
}
