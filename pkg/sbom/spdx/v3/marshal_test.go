package v3_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"testing"
	"time"

	"github.com/mitchellh/hashstructure/v2"
	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dtypes "github.com/aquasecurity/trivy-db/pkg/types"
	"github.com/aquasecurity/trivy-db/pkg/vulnsrc/vulnerability"
	"github.com/aquasecurity/trivy/pkg/clock"
	"github.com/aquasecurity/trivy/pkg/digest"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/report"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	"github.com/aquasecurity/trivy/pkg/sbom/spdx"
	tspdx "github.com/aquasecurity/trivy/pkg/sbom/spdx/v3"
	"github.com/aquasecurity/trivy/pkg/types"
	"github.com/aquasecurity/trivy/pkg/uuid"
)

// log4jVulnerability returns the details of the vulnerability that is detected in several packages.
func log4jVulnerability() dtypes.Vulnerability {
	return dtypes.Vulnerability{
		Title:       "log4j-core: remote code execution",
		Description: "Apache Log4j2 allows RCE via JDBC Appender.",
		References: []string{
			"https://avd.aquasec.com/nvd/cve-2021-44832",
			"https://logging.apache.org/log4j/2.x/security.html",
			// Duplicated references are written once
			"https://logging.apache.org/log4j/2.x/security.html",
		},
		// The severities of all the sources are written as properties of the vulnerability
		VendorSeverity: dtypes.VendorSeverity{
			vulnerability.NVD: dtypes.SeverityMedium,
			// The CVSS assessment has the severity calculated from the score, not the severity of the source
			vulnerability.RedHat: dtypes.SeverityLow,
			// The source without CVSS
			vulnerability.Debian: dtypes.SeverityLow,
			vulnerability.GHSA:   dtypes.SeverityMedium,
			// The unknown severity is skipped
			vulnerability.OSV: dtypes.Severity(99),
		},
		CVSS: dtypes.VendorCVSS{
			vulnerability.NVD: {
				V2Vector: "AV:N/AC:M/Au:S/C:C/I:C/A:C",
				V2Score:  8.5,
				V3Vector: "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
				V3Score:  6.6,
			},
			vulnerability.RedHat: {
				V3Vector: "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
				V3Score:  6.6,
			},
			// The CVSS without a score is not written
			vulnerability.GHSA: {
				V3Vector: "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H",
			},
		},
		PublishedDate:    new(time.Date(2021, 12, 28, 20, 15, 7, 123, time.UTC)),
		LastModifiedDate: new(time.Date(2023, 11, 7, 3, 39, 0, 0, time.UTC)),
	}
}

// bomWithoutRoot returns a BOM that has components but no root component,
// e.g. an SPDX SBOM without a DESCRIBES relationship from SPDXRef-DOCUMENT.
func bomWithoutRoot() *core.BOM {
	bom := core.NewBOM(core.Options{})
	bom.AddComponent(&core.Component{
		Type:    core.TypeLibrary,
		Name:    "jackson-databind",
		Group:   "com.fasterxml.jackson.core",
		Version: "2.13.4.1",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:      packageurl.TypeMaven,
				Namespace: "com.fasterxml.jackson.core",
				Name:      "jackson-databind",
				Version:   "2.13.4.1",
			},
		},
	})
	return bom
}

// bomWithPackageRoot returns a scanned SBOM whose root is a regular package with a version, a license and a file.
func bomWithPackageRoot() *core.BOM {
	bom := core.NewBOM(core.Options{})
	root := &core.Component{
		Type:     core.TypeLibrary,
		Name:     "examplemaven",
		Version:  "0.0.1",
		Licenses: []string{"Apache-2.0"},
		Root:     true,
		Files: []core.File{
			{
				Path:    "src/main/java/com/example/App.java",
				Digests: []digest.SourcedDigest{{Digest: "sha1:a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1"}},
			},
		},
	}
	lib := &core.Component{
		Type:    core.TypeLibrary,
		Name:    "junit",
		Group:   "junit",
		Version: "3.8.1",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:      packageurl.TypeMaven,
				Namespace: "junit",
				Name:      "junit",
				Version:   "3.8.1",
			},
		},
	}
	bom.AddComponent(root)
	bom.AddRelationship(root, lib, core.RelationshipDependsOn)
	return bom
}

// bomWithAllTypes returns a BOM of a VM that has a component of every type.
func bomWithAllTypes() *core.BOM {
	bom := core.NewBOM(core.Options{})
	root := &core.Component{
		Type: core.TypeVM,
		Name: "disk.img",
		Root: true,
	}
	platform := &core.Component{
		Type:    core.TypePlatform,
		Name:    "k8s",
		Version: "1.30.0",
	}
	container := &core.Component{
		Type: core.TypeContainerImage,
		Name: "nginx:latest",
	}
	osComponent := &core.Component{
		Type:    core.TypeOS,
		Name:    "debian",
		Version: "12.5",
	}
	app := &core.Component{
		Type: core.TypeApplication,
		Name: "package-lock.json",
	}
	lib := &core.Component{
		Type:     core.TypeLibrary,
		Name:     "express",
		Version:  "4.18.2",
		Supplier: "expressjs",
		Files: []core.File{
			{
				// The digest of the package itself
				Digests: []digest.SourcedDigest{
					{Digest: "sha256:3b4e2c9e5d9b0e5f7c2f6a3b1d8e9f0a1b2c3d4e5f60718293a4b5c6d7e8f901"},
					// SHA-384 is not supported
					{Digest: "sha384:0a1b2c3d4e5f60718293a4b5c6d7e8f9"},
				},
			},
			{
				Path: "node_modules/express/index.js",
				Digests: []digest.SourcedDigest{
					{Digest: "sha1:a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9b1"},
					{Digest: "sha512:ab12"},
				},
			},
			{
				// The same file in another package
				Path:    "node_modules/shared.js",
				Digests: []digest.SourcedDigest{{Digest: "md5:7459cec61bb4d1b0ca8107e25e0dd005"}},
			},
		},
	}
	lib2 := &core.Component{
		Type:    core.TypeLibrary,
		Name:    "body-parser",
		Version: "1.20.1",
		Properties: core.Properties{
			{
				Name:  "PkgType",
				Value: "npm",
			},
			{
				// A property of another tool keeps its name
				Name:     "custom:owner",
				Value:    "team-a",
				External: true,
			},
			{
				// A property in another namespace gets the namespace instead of the Trivy one
				Name:      "Owner",
				Value:     "team-b",
				Namespace: "example:",
			},
		},
		Files: []core.File{
			{
				Path:    "node_modules/shared.js",
				Digests: []digest.SourcedDigest{{Digest: "md5:7459cec61bb4d1b0ca8107e25e0dd005"}},
			},
		},
	}

	bom.AddComponent(root)
	bom.AddRelationship(root, platform, core.RelationshipContains)
	bom.AddRelationship(root, container, core.RelationshipContains)
	bom.AddRelationship(root, osComponent, core.RelationshipContains)
	bom.AddRelationship(root, app, core.RelationshipContains)
	bom.AddRelationship(app, lib, core.RelationshipContains)
	bom.AddRelationship(app, lib2, core.RelationshipContains)
	bom.AddRelationship(lib, lib2, core.RelationshipDependsOn)
	// A component without dependencies
	bom.AddRelationship(lib2, nil, core.RelationshipDependsOn)
	return bom
}

func TestMarshaler_Marshal(t *testing.T) {
	testCases := []struct {
		name        string
		inputReport types.Report
		wantFile    string
	}{
		{
			name: "container scan",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				ArtifactName:  "rails:latest",
				ArtifactType:  ftypes.TypeContainerImage,
				Metadata: types.Metadata{
					Size: 1024,
					OS: &ftypes.OS{
						Family: ftypes.CentOS,
						Name:   "8.3.2011",
					},
					ImageID:     "sha256:5d0da3dc976460b72c77d94c8a1ad043720b0416bfc16c52c45d4847e53fadb6",
					RepoTags:    []string{"rails:latest"},
					RepoDigests: []string{"rails@sha256:a27fd8080b517143cbbbab9dfb7c8571c40d67d534bbdee55bd6c473f432b177"},
				},
				Results: types.Results{
					{
						Target: "rails:latest (centos 8.3.2011)",
						Class:  types.ClassOSPkg,
						Type:   ftypes.CentOS,
						Packages: []ftypes.Package{
							{
								Name:    "binutils",
								Version: "2.30",
								Release: "93.el8",
								Arch:    "aarch64",
								Identifier: ftypes.PkgIdentifier{
									UID: "F4C10A4371C93487",
									PURL: &packageurl.PackageURL{
										Type:      packageurl.TypeRPM,
										Namespace: "centos",
										Name:      "binutils",
										Version:   "2.30-93.el8",
										Qualifiers: packageurl.Qualifiers{
											{Key: "arch", Value: "aarch64"},
											{Key: "distro", Value: "centos-8.3.2011"},
										},
									},
								},
								SrcName:    "binutils",
								SrcVersion: "2.30",
								SrcRelease: "93.el8",
								Licenses:   []string{"GPLv3+"},
								Maintainer: "CentOS",
								Digests: []digest.SourcedDigest{
									{Digest: "md5:7459cec61bb4d1b0ca8107e25e0dd005", Source: digest.SourceRPMSigMD5},
								},
							},
						},
					},
					{
						Target: "app/Gemfile.lock",
						Class:  types.ClassLangPkg,
						Type:   ftypes.Bundler,
						Packages: []ftypes.Package{
							{
								Name:    "actionpack",
								Version: "7.0.1",
								Identifier: ftypes.PkgIdentifier{
									UID: "92D6B6D3FF6F8FF5",
									PURL: &packageurl.PackageURL{
										Type:    packageurl.TypeGem,
										Name:    "actionpack",
										Version: "7.0.1",
									},
								},
							},
						},
					},
				},
			},
			wantFile: "testdata/golden/container.json",
		},
		{
			name: "fs scan with various licenses",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				// The characters that are not allowed in an IRI are percent-encoded in the IDs.
				ArtifactName: "my project #1/pom.xml",
				ArtifactType: ftypes.TypeFilesystem,
				Results: types.Results{
					{
						Target: "pom.xml",
						Class:  types.ClassLangPkg,
						Type:   ftypes.Pom,
						Packages: []ftypes.Package{
							{
								ID:      "com.example:example:1.0.0::abcdef1234567001",
								Name:    "com.example:example",
								Version: "1.0.0",
								Identifier: ftypes.PkgIdentifier{
									PURL: &packageurl.PackageURL{
										Type:      packageurl.TypeMaven,
										Namespace: "com.example",
										Name:      "example",
										Version:   "1.0.0",
									},
								},
								Licenses: []string{
									"text://BSD-4-clause",
									"BSD-4-clause or LGPL-2.0-only",
									"AFL 3.0 with wrong-exceptions",
									"AFL 3.0 with Autoconf-exception-3.0",
									"text://UNKNOWN",
									"UNKNOWN",
								},
							},
							{
								ID:       "com.example:other:2.0.0::abcdef1234567002",
								Name:     "com.example:other",
								Version:  "2.0.0",
								Licenses: []string{"MIT"},
							},
							{
								ID:       "com.example:another:3.0.0::abcdef1234567003",
								Name:     "com.example:another",
								Version:  "3.0.0",
								Licenses: []string{"MIT"},
							},
						},
					},
				},
			},
			wantFile: "testdata/golden/licenses.json",
		},
		{
			name: "repository scan",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				ArtifactName:  "https://github.com/aquasecurity/trivy-ci-test",
				ArtifactType:  ftypes.TypeRepository,
				Results: types.Results{
					{
						Target: "Java",
						Class:  types.ClassLangPkg,
						Type:   ftypes.Jar,
						Packages: []ftypes.Package{
							{
								Name:    "org.apache.logging.log4j:log4j-core",
								Version: "2.17.0",
								Identifier: ftypes.PkgIdentifier{
									UID: "7a5f9c2e8b1d4036",
									PURL: &packageurl.PackageURL{
										Type:      packageurl.TypeMaven,
										Namespace: "org.apache.logging.log4j",
										Name:      "log4j-core",
										Version:   "2.17.0",
									},
								},
							},
							{
								Name:    "org.apache.logging.log4j:log4j-api",
								Version: "2.17.0",
								Identifier: ftypes.PkgIdentifier{
									UID: "c31e6b09d4a8f725",
									PURL: &packageurl.PackageURL{
										Type:      packageurl.TypeMaven,
										Namespace: "org.apache.logging.log4j",
										Name:      "log4j-api",
										Version:   "2.17.0",
									},
								},
							},
						},
						Vulnerabilities: []types.DetectedVulnerability{
							{
								VulnerabilityID:  "CVE-2021-44832",
								PkgName:          "org.apache.logging.log4j:log4j-core",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "7a5f9c2e8b1d4036"},
								InstalledVersion: "2.17.0",
								FixedVersion:     "2.3.2, 2.12.4, 2.17.1",
								Status:           dtypes.StatusFixed,
								PrimaryURL:       "https://avd.aquasec.com/nvd/cve-2021-44832",
								Vulnerability:    log4jVulnerability(),
								// The data source is the supplier of the VEX assessment
								DataSource: &dtypes.DataSource{
									ID:   vulnerability.GHSA,
									Name: "GitHub Security Advisory Maven",
									URL:  "https://github.com/advisories?query=type%3Areviewed+ecosystem%3Amaven",
								},
							},
							{
								// The vulnerability detected in several packages is one element
								VulnerabilityID:  "CVE-2021-44832",
								PkgName:          "org.apache.logging.log4j:log4j-api",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "c31e6b09d4a8f725"},
								InstalledVersion: "2.17.0",
								FixedVersion:     "2.17.1",
								PrimaryURL:       "https://avd.aquasec.com/nvd/cve-2021-44832",
								Vulnerability:    log4jVulnerability(),
							},
							{
								// A vulnerability without details
								VulnerabilityID:  "CVE-2021-45105",
								PkgName:          "org.apache.logging.log4j:log4j-core",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "7a5f9c2e8b1d4036"},
								InstalledVersion: "2.17.0",
								Status:           dtypes.StatusWillNotFix,
							},
							{
								// Not a CVE
								VulnerabilityID:  "GHSA-8489-44mv-ggj8",
								PkgName:          "org.apache.logging.log4j:log4j-api",
								PkgIdentifier:    ftypes.PkgIdentifier{UID: "c31e6b09d4a8f725"},
								InstalledVersion: "2.17.0",
								Status:           dtypes.StatusUnderInvestigation,
								PrimaryURL:       "https://github.com/advisories/GHSA-8489-44mv-ggj8",
								Title:            "Improper Input Validation and Injection in Apache Log4j2",
								CVSS: dtypes.VendorCVSS{
									vulnerability.GHSA: {
										V3Vector:  "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
										V3Score:   8.1,
										V40Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
										V40Score:  9.3,
									},
								},
							},
						},
					},
				},
			},
			wantFile: "testdata/golden/repository.json",
		},
		{
			name: "components of all types",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				ArtifactName:  "disk.img",
				ArtifactType:  ftypes.TypeVM,
				BOM:           bomWithAllTypes(),
			},
			wantFile: "testdata/golden/all-types.json",
		},
		{
			// A reused SBOM may have no root component, e.g. an SPDX SBOM without a DESCRIBES relationship.
			name: "no root component",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				ArtifactName:  "empty/path",
				ArtifactType:  ftypes.TypeFilesystem,
				BOM:           bomWithoutRoot(),
			},
			wantFile: "testdata/golden/no-root.json",
		},
		{
			// The root of a scanned SBOM can be a regular package.
			name: "package as root component",
			inputReport: types.Report{
				SchemaVersion: report.SchemaVersion,
				ArtifactName:  "examplemaven.spdx3.json",
				ArtifactType:  ftypes.TypeSPDX,
				BOM:           bomWithPackageRoot(),
			},
			wantFile: "testdata/golden/package-root.json",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Fake function calculating the hash value
			h := fnv.New64()
			hasher := func(v any, _ hashstructure.Format, _ *hashstructure.HashOptions) (uint64, error) {
				h.Reset()

				var str string
				switch vv := v.(type) {
				case *core.Component:
					str = vv.Name + vv.Version + vv.SrcFile
					for _, f := range vv.Files {
						str += f.Path
					}
				default:
					str = fmt.Sprintf("%+v", v)
				}

				if _, err := h.Write([]byte(str)); err != nil {
					return 0, err
				}

				return h.Sum64(), nil
			}

			ctx := clock.With(t.Context(), time.Date(2021, 8, 25, 12, 20, 30, 5, time.UTC))
			uuid.SetFakeUUID(t, "3ff14136-e09f-4df9-80ea-%012d")

			marshaler := tspdx.NewMarshaler("0.56.2", tspdx.WithHasher(hasher))

			// Convert into an intermediate representation
			bom, err := sbomio.NewEncoder().Encode(tc.inputReport)
			require.NoError(t, err)

			marshal := func(t *testing.T) string {
				t.Helper()

				spdxDoc, err := marshaler.Marshal(ctx, bom)
				require.NoError(t, err)

				var buf bytes.Buffer
				require.NoError(t, tspdx.Write(spdxDoc, &buf))
				return buf.String()
			}
			got := marshal(t)

			want, err := os.ReadFile(tc.wantFile)
			require.NoError(t, err)
			assert.JSONEq(t, string(want), got)

			// The output must not depend on the order of the library output
			for range 5 {
				assert.Equal(t, got, marshal(t))
			}

			// The document must be decoded into the same SBOM
			var wantSBOM, gotSBOM types.SBOM
			require.NoError(t, sbomio.NewDecoder(bom).Decode(ctx, &wantSBOM))

			var unmarshaled tspdx.SPDX
			require.NoError(t, json.Unmarshal([]byte(got), &unmarshaled))
			require.NoError(t, sbomio.NewDecoder(unmarshaled.BOM).Decode(ctx, &gotSBOM))

			// Not compare BOM
			wantSBOM.BOM, gotSBOM.BOM = nil, nil

			// The licenses of a package are written as one normalized license expression
			normalize := func(pkgs ftypes.Packages) {
				for i, pkg := range pkgs {
					if len(pkg.Licenses) == 0 {
						continue
					}
					expr, _, err := spdx.NormalizeLicenses(hasher, pkg.Licenses)
					require.NoError(t, err)
					pkgs[i].Licenses = []string{expr}
				}
			}
			for _, info := range wantSBOM.Packages {
				normalize(info.Packages)
			}
			for _, app := range wantSBOM.Applications {
				normalize(app.Packages)
			}

			// The SPDX IDs are assigned when the document is written,
			// so only the packages read from the document have them.
			clearSPDXIDs := func(pkgs ftypes.Packages) {
				for i := range pkgs {
					pkgs[i].Identifier.SPDXID = ""
				}
			}
			for _, info := range gotSBOM.Packages {
				clearSPDXIDs(info.Packages)
			}
			for _, app := range gotSBOM.Applications {
				clearSPDXIDs(app.Packages)
			}
			assert.Equal(t, wantSBOM, gotSBOM)
		})
	}
}
