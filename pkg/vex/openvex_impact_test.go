package vex

import (
	"testing"

	openvex "github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/types"
)

func TestOpenVEX_NotAffected_carriesImpactStatement(t *testing.T) {
	const purlStr = "pkg:deb/ubuntu/curl@7.68.0"
	purl, err := packageurl.FromString(purlStr)
	require.NoError(t, err)
	product := &core.Component{PkgIdentifier: ftypes.PkgIdentifier{PURL: &purl}}

	statement := func(vulnID string, impact, notes string) openvex.Statement {
		return openvex.Statement{
			Vulnerability:   openvex.Vulnerability{Name: openvex.VulnerabilityID(vulnID)},
			Products:        []openvex.Product{{Component: openvex.Component{ID: purlStr}}},
			Status:          openvex.StatusNotAffected,
			Justification:   openvex.VulnerableCodeNotInExecutePath,
			ImpactStatement: impact,
			StatusNotes:     notes,
		}
	}
	doc := openvex.New()
	doc.Statements = []openvex.Statement{
		statement("CVE-2024-0001", " impact text ", "notes text"),
		statement("CVE-2024-0002", "", " only notes "),
		statement("CVE-2024-0003", "", ""),
	}

	tests := []struct {
		vulnID string
		want   string
	}{
		{"CVE-2024-0001", "impact text"},
		{"CVE-2024-0002", "only notes"},
		{"CVE-2024-0003", ""},
	}
	for _, tt := range tests {
		t.Run(tt.vulnID, func(t *testing.T) {
			got, ok := newOpenVEX(doc, "test").NotAffected(types.DetectedVulnerability{VulnerabilityID: tt.vulnID}, product, nil)
			require.True(t, ok)
			assert.Equal(t, tt.want, got.ImpactStatement)
			assert.Equal(t, string(openvex.VulnerableCodeNotInExecutePath), got.Statement, "the justification stays in Statement")
		})
	}
}
