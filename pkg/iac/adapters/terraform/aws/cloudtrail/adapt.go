package cloudtrail

import (
	"github.com/aquasecurity/trivy/pkg/iac/providers/aws/cloudtrail"
	"github.com/aquasecurity/trivy/pkg/iac/terraform"
)

func Adapt(modules terraform.Modules) cloudtrail.CloudTrail {
	return cloudtrail.CloudTrail{
		Trails: adaptTrails(modules),
	}
}

func adaptTrails(modules terraform.Modules) []cloudtrail.Trail {
	var trails []cloudtrail.Trail

	for _, module := range modules {
		for _, resource := range module.GetResourcesByType("aws_cloudtrail") {
			trails = append(trails, adaptTrail(resource))
		}
	}
	return trails
}

func adaptTrail(resource *terraform.Block) cloudtrail.Trail {
	nameAttr := resource.GetAttribute("name")
	nameVal := nameAttr.AsStringValueOrDefault("", resource)

	enableLogFileValidationAttr := resource.GetAttribute("enable_log_file_validation")
	enableLogFileValidationVal := enableLogFileValidationAttr.AsBoolValueOrDefault(false, resource)

	isMultiRegionAttr := resource.GetAttribute("is_multi_region_trail")
	isMultiRegionVal := isMultiRegionAttr.AsBoolValueOrDefault(false, resource)

	KMSKeyIDAttr := resource.GetAttribute("kms_key_id")
	KMSKeyIDVal := KMSKeyIDAttr.AsStringValueOrDefault("", resource)

	return cloudtrail.Trail{
		Metadata:                  resource.GetMetadata(),
		Name:                      nameVal,
		EnableLogFileValidation:   enableLogFileValidationVal,
		IsMultiRegion:             isMultiRegionVal,
		KMSKeyID:                  KMSKeyIDVal,
		CloudWatchLogsLogGroupArn: resource.GetAttribute("cloud_watch_logs_group_arn").AsStringValueOrDefault("", resource),
		IsLogging:                 resource.GetAttribute("enable_logging").AsBoolValueOrDefault(true, resource),
		BucketName:                resource.GetAttribute("s3_bucket_name").AsStringValueOrDefault("", resource),
		EventSelectors:            adaptEventSelectors(resource),
		AdvancedEventSelectors:    adaptAdvancedEventSelectors(resource),
	}
}

func adaptEventSelectors(resource *terraform.Block) []cloudtrail.EventSelector {
	var selectors []cloudtrail.EventSelector
	for _, selBlock := range resource.GetBlocks("event_selector") {
		var resources []cloudtrail.DataResource
		for _, resBlock := range selBlock.GetBlocks("data_resource") {
			resources = append(resources, cloudtrail.DataResource{
				Metadata: resBlock.GetMetadata(),
				Type:     resBlock.GetAttribute("type").AsStringValueOrDefault("", resBlock),
				Values:   resBlock.GetAttribute("values").AsStringValues(),
			})
		}
		selectors = append(selectors, cloudtrail.EventSelector{
			Metadata:      selBlock.GetMetadata(),
			DataResources: resources,
			ReadWriteType: selBlock.GetAttribute("read_write_type").AsStringValueOrDefault("All", selBlock),
		})
	}
	return selectors
}

func adaptAdvancedEventSelectors(resource *terraform.Block) []cloudtrail.AdvancedEventSelector {
	var selectors []cloudtrail.AdvancedEventSelector
	for _, selBlock := range resource.GetBlocks("advanced_event_selector") {
		var fieldSelectors []cloudtrail.AdvancedFieldSelector
		for _, fieldBlock := range selBlock.GetBlocks("field_selector") {
			fieldSelectors = append(fieldSelectors, cloudtrail.AdvancedFieldSelector{
				Metadata:      fieldBlock.GetMetadata(),
				Field:         fieldBlock.GetAttribute("field").AsStringValueOrDefault("", fieldBlock),
				Equals:        fieldBlock.GetAttribute("equals").AsStringValues(),
				NotEquals:     fieldBlock.GetAttribute("not_equals").AsStringValues(),
				StartsWith:    fieldBlock.GetAttribute("starts_with").AsStringValues(),
				NotStartsWith: fieldBlock.GetAttribute("not_starts_with").AsStringValues(),
				EndsWith:      fieldBlock.GetAttribute("ends_with").AsStringValues(),
				NotEndsWith:   fieldBlock.GetAttribute("not_ends_with").AsStringValues(),
			})
		}
		selectors = append(selectors, cloudtrail.AdvancedEventSelector{
			Metadata:       selBlock.GetMetadata(),
			Name:           selBlock.GetAttribute("name").AsStringValueOrDefault("", selBlock),
			FieldSelectors: fieldSelectors,
		})
	}
	return selectors
}
