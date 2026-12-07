package emr

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func getSecurityConfigurations(ctx parser.FileContext) []emr.SecurityConfiguration {
	var configs []emr.SecurityConfiguration
	for _, r := range ctx.GetResourcesByType("AWS::EMR::SecurityConfiguration") {
		configs = append(configs, emr.SecurityConfiguration{
			Metadata:      r.Metadata(),
			Name:          r.GetStringProperty("Name"),
			Configuration: getConfiguration(r),
		})
	}
	return configs
}

// getConfiguration returns the security configuration as a JSON string,
// the same form that the Terraform adapter produces from aws_emr_security_configuration.
// The checks decode it with json.unmarshal.
// cf. https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-emr-securityconfiguration.html
func getConfiguration(r *parser.Resource) iacTypes.StringValue {
	prop := r.GetProperty("SecurityConfiguration")
	switch {
	case prop.IsNil():
		return iacTypes.StringDefault("", r.Metadata())
	case prop.IsUnresolved():
		return iacTypes.StringUnresolvable(prop.Metadata())
	default:
		return iacTypes.String(prop.GetJsonBytesAsString(), prop.Metadata())
	}
}
