package cloudtrail

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/cloudtrail"
	"github.com/aquasecurity/trivy/pkg/iac/scanners/cloudformation/parser"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
)

func getCloudTrails(ctx parser.FileContext) (trails []cloudtrail.Trail) {
	cloudtrailResources := ctx.GetResourcesByType("AWS::CloudTrail::Trail")

	for _, r := range cloudtrailResources {
		ct := cloudtrail.Trail{
			Metadata:                  r.Metadata(),
			Name:                      r.GetStringProperty("TrailName"),
			EnableLogFileValidation:   r.GetBoolProperty("EnableLogFileValidation"),
			IsMultiRegion:             r.GetBoolProperty("IsMultiRegionTrail"),
			KMSKeyID:                  r.GetStringProperty("KmsKeyId"),
			CloudWatchLogsLogGroupArn: r.GetStringProperty("CloudWatchLogsLogGroupArn"),
			IsLogging:                 r.GetBoolProperty("IsLogging"),
			BucketName:                r.GetStringProperty("S3BucketName"),
			EventSelectors:            getEventSelectors(r),
			AdvancedEventSelectors:    getAdvancedEventSelectors(r),
		}

		trails = append(trails, ct)
	}
	return trails
}

func getEventSelectors(r *parser.Resource) []cloudtrail.EventSelector {
	prop := r.GetProperty("EventSelectors")
	if !prop.IsList() {
		return nil
	}

	var selectors []cloudtrail.EventSelector
	for _, selProp := range prop.AsList() {
		if !selProp.IsMap() {
			continue
		}

		var resources []cloudtrail.DataResource
		if dataResProp := selProp.GetProperty("DataResources"); dataResProp.IsList() {
			for _, resProp := range dataResProp.AsList() {
				if !resProp.IsMap() {
					continue
				}
				resources = append(resources, cloudtrail.DataResource{
					Metadata: resProp.Metadata(),
					Type:     resProp.GetStringProperty("Type"),
					Values:   getStringValues(resProp, "Values"),
				})
			}
		}

		selectors = append(selectors, cloudtrail.EventSelector{
			Metadata:      selProp.Metadata(),
			DataResources: resources,
			ReadWriteType: selProp.GetStringProperty("ReadWriteType", "All"),
		})
	}
	return selectors
}

func getAdvancedEventSelectors(r *parser.Resource) []cloudtrail.AdvancedEventSelector {
	prop := r.GetProperty("AdvancedEventSelectors")
	if !prop.IsList() {
		return nil
	}

	var selectors []cloudtrail.AdvancedEventSelector
	for _, selProp := range prop.AsList() {
		if !selProp.IsMap() {
			continue
		}

		var fieldSelectors []cloudtrail.AdvancedFieldSelector
		if fieldsProp := selProp.GetProperty("FieldSelectors"); fieldsProp.IsList() {
			for _, fieldProp := range fieldsProp.AsList() {
				if !fieldProp.IsMap() {
					continue
				}
				fieldSelectors = append(fieldSelectors, cloudtrail.AdvancedFieldSelector{
					Metadata:      fieldProp.Metadata(),
					Field:         fieldProp.GetStringProperty("Field"),
					Equals:        getStringValues(fieldProp, "Equals"),
					NotEquals:     getStringValues(fieldProp, "NotEquals"),
					StartsWith:    getStringValues(fieldProp, "StartsWith"),
					NotStartsWith: getStringValues(fieldProp, "NotStartsWith"),
					EndsWith:      getStringValues(fieldProp, "EndsWith"),
					NotEndsWith:   getStringValues(fieldProp, "NotEndsWith"),
				})
			}
		}

		selectors = append(selectors, cloudtrail.AdvancedEventSelector{
			Metadata:       selProp.Metadata(),
			Name:           selProp.GetStringProperty("Name"),
			FieldSelectors: fieldSelectors,
		})
	}
	return selectors
}

func getStringValues(parent *parser.Property, name string) []iacTypes.StringValue {
	prop := parent.GetProperty(name)
	if !prop.IsList() {
		if prop != parent && prop.IsUnresolved() {
			return []iacTypes.StringValue{iacTypes.StringUnresolvable(prop.Metadata())}
		}
		return nil
	}

	var values []iacTypes.StringValue
	for _, el := range prop.AsList() {
		if el == nil {
			continue
		}
		if el.IsString() || el.IsUnresolved() {
			values = append(values, el.AsStringValue())
		}
	}
	return values
}
