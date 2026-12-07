package emr

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/emr"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

// Adapt adapts a CloudFormation EMR instance.
func Adapt(cfFile parser.FileContext) emr.EMR {
	return emr.EMR{
		SecurityConfiguration: getSecurityConfigurations(cfFile),
	}
}

func getSecurityConfigurations(cfFile parser.FileContext) (configs []emr.SecurityConfiguration) {
	for _, r := range cfFile.GetResourcesByType("AWS::EMR::SecurityConfiguration") {
		configVal := r.StringDefault("")
		if configProp := r.GetProperty("SecurityConfiguration"); configProp.IsNotNil() {
			if configProp.IsString() {
				configVal = configProp.AsStringValue()
			} else {
				configVal = iacTypes.String(configProp.GetJsonBytesAsString(), configProp.Metadata())
			}
		}

		configs = append(configs, emr.SecurityConfiguration{
			Metadata:      r.Metadata(),
			Name:          r.GetStringProperty("Name"),
			Configuration: configVal,
		})
	}
	return configs
}
