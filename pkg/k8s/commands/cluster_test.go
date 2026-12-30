package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/compliance/spec"
	"github.com/aquasecurity/trivy/pkg/flag"
	iacTypes "github.com/aquasecurity/trivy/pkg/iac/types"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestNormalizeComplianceReportFormat(t *testing.T) {
	tests := []struct {
		name     string
		opts     flag.Options
		expected string
	}{
		{
			name: "compliance with report=all and table format overrides to summary",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					Format:       types.FormatTable,
					ReportFormat: "all",
					Compliance: spec.ComplianceSpec{
						Spec: iacTypes.Spec{
							ID: "k8s-cis-1.23",
						},
					},
				},
			},
			expected: "summary",
		},
		{
			name: "compliance with report=all and json format keeps all",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					Format:       types.FormatJSON,
					ReportFormat: "all",
					Compliance: spec.ComplianceSpec{
						Spec: iacTypes.Spec{
							ID: "k8s-cis-1.23",
						},
					},
				},
			},
			expected: "all",
		},
		{
			name: "compliance with report=summary and table format keeps summary",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					Format:       types.FormatTable,
					ReportFormat: "summary",
					Compliance: spec.ComplianceSpec{
						Spec: iacTypes.Spec{
							ID: "k8s-cis-1.23",
						},
					},
				},
			},
			expected: "summary",
		},
		{
			name: "without compliance and report=all with table format keeps all",
			opts: flag.Options{
				ReportOptions: flag.ReportOptions{
					Format:       types.FormatTable,
					ReportFormat: "all",
				},
			},
			expected: "all",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := normalizeComplianceReportFormat(t.Context(), tt.opts)
			assert.Equal(t, tt.expected, got.ReportFormat)
		})
	}
}
