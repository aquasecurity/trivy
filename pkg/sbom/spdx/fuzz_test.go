package spdx

import (
	"bytes"
	"testing"

	"github.com/aquasecurity/trivy/pkg/sbom/core"
)

func FuzzSPDXUnmarshalJSON(f *testing.F) {
	seeds := []string{
		`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"doc",` +
			`"documentNamespace":"https://example.com/doc","creationInfo":{"created":"2024-01-01T00:00:00Z","creators":["Tool: trivy"]},` +
			`"packages":[{"name":"p","SPDXID":"SPDXRef-p","downloadLocation":"NOASSERTION","filesAnalyzed":false,` +
			`"sourceInfo":"trivy:lang:golang"}],"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT",` +
			`"relatedSpdxElement":"SPDXRef-p","relationshipType":"CONTAINS"}]}`,
		`{"spdxVersion":"SPDX-2.2","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"doc",` +
			`"documentNamespace":"https://example.com/doc","creationInfo":{"created":"2024-01-01T00:00:00Z","creators":["Tool: trivy"]},` +
			`"files":[{"fileName":"app/main.go","SPDXID":"SPDXRef-file1","checksums":[{"algorithm":"SHA1","checksumValue":"00"}]}],` +
			`"annotations":[{"annotationDate":"2024-01-01T00:00:00Z","annotationType":"REVIEW","annotator":"Person: a","comment":"c"}]}`,
		`{"spdxVersion":"SPDX-2.3"}`,
		`not json`,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		s := new(SPDX)
		_ = s.UnmarshalJSON(data)
	})
}

func FuzzSPDXTagValue(f *testing.F) {
	seeds := []string{
		`SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: doc
DocumentNamespace: https://example.com/doc
Creator: Tool: trivy
Created: 2024-01-01T00:00:00Z

PackageName: p
SPDXID: SPDXRef-p
PackageDownloadLocation: NOASSERTION
FilesAnalyzed: false
`,
		`SPDXVersion: SPDX-2.2
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: doc
DocumentNamespace: https://example.com/doc
Creator: Tool: trivy
Created: 2024-01-01T00:00:00Z

FileName: app/main.go
SPDXID: SPDXRef-file1
FileChecksum: SHA1: 0000000000000000000000000000000000000000

Relationship: SPDXRef-DOCUMENT CONTAINS SPDXRef-file1
`,
		`SPDXVersion: SPDX-2.2
`,
		`garbage`,
	}
	for _, seed := range seeds {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		s := &SPDX{BOM: core.NewBOM(core.Options{})}
		tv := NewTVDecoder(bytes.NewReader(data))
		_ = tv.Decode(s)
	})
}
