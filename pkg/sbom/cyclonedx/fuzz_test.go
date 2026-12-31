package cyclonedx

import "testing"

func FuzzCycloneDXUnmarshal(f *testing.F) {
	seeds := []string{
		`{"bomFormat":"CycloneDX","specVersion":"1.5","serialNumber":"urn:uuid:12345678-1234-1234-1234-123456789012",` +
			`"components":[{"type":"library","bom-ref":"ref-1","name":"a","version":"1.0.0","purl":"pkg:golang/a@1.0.0"}],` +
			`"dependencies":[{"ref":"ref-1","dependsOn":["ref-1"]}]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.4",` +
			`"components":[{"type":"library","name":"x","hashes":[{"alg":"SHA-256","content":"aa"}],` +
			`"licenses":[{"license":{"id":"MIT"}}],"externalReferences":[{"type":"website","url":"https://example.com"}]}]}`,
		`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"component":{"type":"application","name":"root"}},` +
			`"components":[{"type":"framework","name":"f","properties":[{"name":"trivy:file:filePath","value":"etc/passwd"}]}]}`,
		`{`,
		``,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		bom := new(BOM)
		_ = bom.UnmarshalJSON(data)
	})
}
