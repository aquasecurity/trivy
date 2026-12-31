package jdk_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/detector/library/compare/jdk"
)

func TestComparer_MatchVersion(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		constraint string
		want       bool
	}{
		{name: "older minor vulnerable", version: "17.0.13+11", constraint: ">=17.0.6, <17.0.21.1+2", want: true},
		{name: "patched 4-part version", version: "17.0.21.1+2", constraint: "<17.0.21.1+2", want: false},
		{name: "same release lower build vulnerable", version: "17.0.13+9", constraint: "<17.0.13+11", want: true},
		{name: "same release equal build not vulnerable", version: "17.0.13+11", constraint: "<17.0.13+11", want: false},
		{name: "or constraint matches 21 line", version: "21.0.5+11", constraint: ">=17.0.0, <17.0.21.1+2 || >=21.0.0, <21.0.13.1+2", want: true},
		{name: "different major unaffected", version: "11.0.25+9", constraint: ">=17.0.0, <17.0.21.1+2", want: false},
		{name: "ea build orders before ga build with same number", version: "17.0.13-ea+8", constraint: "<17.0.13+8", want: true},
		{name: "ea build with higher build number still orders before ga", version: "17.0.13-ea+99", constraint: "<17.0.13+1", want: true},
		{name: "ea build orders before ga without build", version: "17.0.13-ea+8", constraint: "<17.0.13", want: true},
		{name: "ga build does not order before ea build", version: "17.0.13+8", constraint: "<17.0.13-ea+8", want: false},
		{name: "ea build compares build number when pre matches", version: "17.0.13-ea+8", constraint: "<17.0.13-ea+11", want: true},
		{name: "ea without build orders before ea with build", version: "17.0.13-ea", constraint: "<17.0.13-ea+8", want: true},
		{name: "legacy 8 ea orders before 8.0 ga", version: "8.0-ea", constraint: "<8.0", want: true},
		{name: "numeric pre-release compares numerically", version: "17.0.13-2", constraint: "<17.0.13-10", want: true},
		{name: "numeric pre-release orders before alphanumeric pre-release", version: "17.0.13-10", constraint: "<17.0.13-ea", want: true},
		{name: "alphanumeric pre-release compares lexicographically", version: "17.0.13-beta", constraint: "<17.0.13-ea", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (jdk.Comparer{}).MatchVersion(tt.version, tt.constraint)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseCorrettoVersions(t *testing.T) {
	rpmTests := []struct {
		rpm  string
		want string
	}{
		{"1:1.8.0_452.b09-2.amzn2023", "8.0.452+9-2"},
		{"1:11.0.13+8-2.amzn2", "11.0.13+8-2"},
		{"1:17.0.1+12-3.amzn2.1", "17.0.1+12-3"},
		{"1:17.0.21.0.10-1.amzn2023.1", "17.0.21+10-1"},
		{"1:17.0.21.1.2-1.amzn2023.1", "17.0.21.1+2-1"},
		{"1:27.0.1.1.4-1.amzn2023.1", "27.0.1.1+4-1"},
	}
	for _, tt := range rpmTests {
		got, ok := jdk.ParseCorrettoRPMVersion(tt.rpm)
		require.True(t, ok, "ParseCorrettoRPMVersion(%q)", tt.rpm)
		assert.Equal(t, tt.want, got.String())
	}

	releaseTests := []struct {
		name   string
		ver    string
		imp    string
		impVer string
		want   string
		ok     bool
	}{
		{name: "corretto 8 rev 2", ver: "8.0.452+9", imp: "Amazon.com Inc.", impVer: "Corretto-8.452.09.2", want: "8.0.452+9-2", ok: true},
		{name: "classic corretto 17 rev 3", ver: "17.0.1+12", imp: "Amazon.com Inc.", impVer: "Corretto-17.0.1.12.3", want: "17.0.1+12-3", ok: true},
		{name: "oct-2026 corretto 17 build 11", ver: "17.0.21+11", imp: "Amazon.com Inc.", impVer: "Corretto-17.0.21.0.11", want: "17.0.21+11-1", ok: true},
		{name: "oct-2026 corretto 17 patch 1 build 2", ver: "17.0.21.1+2", imp: "Amazon.com Inc.", impVer: "Corretto-17.0.21.1.2", want: "17.0.21.1+2-1", ok: true},
		{name: "future 6-part corretto 17 rev 2", ver: "17.0.21.1+2", imp: "Amazon.com Inc.", impVer: "Corretto-17.0.21.1.2.2", want: "17.0.21.1+2-2", ok: true},
		{name: "non-corretto temurin", ver: "21.0.5+11", imp: "Eclipse Adoptium", impVer: "Temurin-21.0.5+11", ok: false},
	}
	for _, tt := range releaseTests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := jdk.ParseCorrettoRelease(tt.ver, tt.imp, tt.impVer)
			assert.Equal(t, tt.ok, ok)
			if tt.ok {
				assert.Equal(t, tt.want, got.String())
			}
		})
	}
}

func TestRequiredModules(t *testing.T) {
	assert.Equal(t, []string{"java.desktop"}, jdk.RequiredModules("Vulnerability in Oracle Java SE (component: 2D)."))
	assert.Equal(t, []string{"jdk.httpserver"}, jdk.RequiredModules("Vulnerability in Oracle Java SE (component: Lightweight HTTP Server)."))
	assert.Equal(t, []string{"java.desktop", "javafx.base", "javafx.graphics", "javafx.controls", "javafx.web", "javafx.fxml", "javafx.media", "javafx.swing"},
		jdk.RequiredModules("Vulnerability in Oracle Java SE (component: AWT, JavaFX)."))
	assert.Nil(t, jdk.RequiredModules("Vulnerability in Oracle Java SE (component: Hotspot)."))
	assert.Nil(t, jdk.RequiredModules("Vulnerability in Oracle Java SE (component: 2D, Libraries)."))
	assert.Nil(t, jdk.RequiredModules("Vulnerability in Oracle Java SE (component: UnknownFutureComponent)."))

	assert.True(t, jdk.ModulesMatch(nil, []string{"java.desktop"}))
	assert.True(t, jdk.ModulesMatch([]string{"java.base", "java.logging"}, nil))
	assert.False(t, jdk.ModulesMatch([]string{"java.base", "java.logging"}, []string{"java.desktop"}))
	assert.True(t, jdk.ModulesMatch([]string{"java.base", "java.desktop"}, []string{"java.desktop"}))
}
