package spdx_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/aquasecurity/trivy/pkg/sbom/core"
	"github.com/aquasecurity/trivy/pkg/sbom/spdx"
)

func TestIsNoLicense(t *testing.T) {
	tests := []struct {
		license string
		want    bool
	}{
		{
			license: "NONE",
			want:    true,
		},
		{
			license: "NOASSERTION",
			want:    true,
		},
		{
			license: "",
			want:    true,
		},
		{
			license: "MIT",
			want:    false,
		},
		{
			license: "MIT AND NOASSERTION",
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.license, func(t *testing.T) {
			assert.Equal(t, tt.want, spdx.IsNoLicense(tt.license))
		})
	}
}

func TestParseSourceInfo(t *testing.T) {
	tests := []struct {
		name        string
		component   *core.Component
		wantName    string
		wantVersion string
	}{
		{
			name: "source package",
			component: &core.Component{
				SrcName:    "openssl",
				SrcVersion: "3.1.4-r5",
			},
			wantName:    "openssl",
			wantVersion: "3.1.4-r5",
		},
		{
			name: "source file",
			component: &core.Component{
				SrcFile: "app/package-lock.json",
			},
		},
		{
			name:      "no source info",
			component: &core.Component{},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, version := spdx.ParseSourceInfo(spdx.SourceInfo(tt.component))
			assert.Equal(t, tt.wantName, name)
			assert.Equal(t, tt.wantVersion, version)
		})
	}
}
