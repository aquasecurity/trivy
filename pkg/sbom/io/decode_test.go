package io_test

import (
	"testing"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/digest"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/sbom/core"
	sbomio "github.com/aquasecurity/trivy/pkg/sbom/io"
	"github.com/aquasecurity/trivy/pkg/types"
)

var (
	apkToolsComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "apk-tools",
		Version: "2.14.10-r4",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeApk,
				Name:    "apk-tools",
				Version: "2.14.10-r4",
				Qualifiers: packageurl.Qualifiers{
					{Key: "arch", Value: "aarch64"},
					{Key: "distro", Value: "wolfi-20230201"},
				},
			},
		},
		Licenses: []string{"GPL-2.0-only"},
	}

	busyboxComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "busybox",
		Version: "1.37.0-r42",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeApk,
				Name:    "busybox",
				Version: "1.37.0-r42",
				Qualifiers: packageurl.Qualifiers{
					{Key: "arch", Value: "aarch64"},
					{Key: "distro", Value: "wolfi-20230201"},
				},
			},
		},
		Licenses: []string{"GPL-2.0-only"},
	}

	caCertificatesComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "ca-certificates-bundle",
		Version: "20241121-r42",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeApk,
				Name:    "ca-certificates-bundle",
				Version: "20241121-r42",
				Qualifiers: packageurl.Qualifiers{
					{Key: "arch", Value: "aarch64"},
					{Key: "distro", Value: "wolfi-20230201"},
				},
			},
		},
		Licenses: []string{"MPL-2.0"},
	}

	wolfiOSComponent = &core.Component{
		Type:    core.TypeOS,
		Name:    "wolfi",
		Version: "20230201",
	}

	rpmTestComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "rpm-package",
		Version: "2.0.0",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeRPM,
				Name:    "rpm-package",
				Version: "2.0.0",
			},
		},
		Properties: core.Properties{
			{
				Name:  core.PropertyContentSet,
				Value: "rhel-9-for-aarch64-appstream-rpms",
			},
			{
				Name:  core.PropertyContentSet,
				Value: "rhel-9-for-aarch64-appstream-source-rpms",
			},
			{
				Name:  core.PropertySrcName,
				Value: "rpm-package",
			},
			{
				Name:  core.PropertySrcVersion,
				Value: "2.0.0",
			},
		},
		Licenses: []string{"GPL-2.0"},
	}

	dockerCEComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "docker-ce",
		Version: "27.3.1-1",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeDebian,
				Name:    "docker-ce",
				Version: "27.3.1-1",
			},
		},
		Properties: core.Properties{
			{
				Name:  core.PropertyRepositoryClass,
				Value: "third-party",
			},
		},
	}

	libc6Component = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "libc6",
		Version: "2.36-9",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeDebian,
				Name:    "libc6",
				Version: "2.36-9",
			},
		},
		Properties: core.Properties{
			{
				Name:  core.PropertyRepositoryClass,
				Value: "official",
			},
		},
	}

	zlib1gComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "zlib1g",
		Version: "1.2.13",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeDebian,
				Name:    "zlib1g",
				Version: "1.2.13",
			},
		},
		Properties: core.Properties{
			{
				Name:  core.PropertyRepositoryClass,
				Value: "foo", // invalid
			},
		},
	}

	orphanedApkComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "orphaned-package",
		Version: "1.0.0",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:    packageurl.TypeApk,
				Name:    "orphaned-package",
				Version: "1.0.0",
				Qualifiers: packageurl.Qualifiers{
					{Key: "arch", Value: "aarch64"},
					{Key: "distro", Value: "wolfi-20230201"},
				},
			},
		},
		Licenses: []string{"MIT"},
	}

	orphanedComposerComponent = &core.Component{
		Type:    core.TypeLibrary,
		Name:    "pear/log",
		Version: "1.13.1",
		PkgIdentifier: ftypes.PkgIdentifier{
			PURL: &packageurl.PackageURL{
				Type:      packageurl.TypeComposer,
				Namespace: "pear",
				Name:      "log",
				Version:   "1.13.1",
			},
		},
	}
)

func TestDecoder_Decode_OSPackages(t *testing.T) {
	tests := []struct {
		name     string
		setupBOM func() *core.BOM
		wantSBOM types.SBOM
		wantErr  string
	}{
		{
			name: "OS packages with OS metadata should be included",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-with-os"
				bom.Version = 1

				// Add OS component
				bom.AddComponent(wolfiOSComponent)

				// Add APK package
				bom.AddComponent(busyboxComponent)

				// Create relationship between OS and package
				bom.AddRelationship(wolfiOSComponent, busyboxComponent, core.RelationshipContains)
				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: &ftypes.OS{
						Family: ftypes.Wolfi,
						Name:   "20230201",
					},
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "busybox@1.37.0-r42",
								Name:       "busybox",
								Version:    "1.37.0-r42",
								Arch:       "aarch64",
								SrcName:    "busybox",
								SrcVersion: "1.37.0-r42",
								Licenses:   []string{"GPL-2.0-only"},
								Identifier: ftypes.PkgIdentifier{
									PURL: busyboxComponent.PkgIdentifier.PURL,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "multiple OS packages without OS metadata should be included and merged",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-multiple-no-os"
				bom.Version = 1

				// Add multiple APK packages including orphaned package
				bom.AddComponent(apkToolsComponent)
				bom.AddComponent(busyboxComponent)
				bom.AddComponent(caCertificatesComponent)
				bom.AddComponent(orphanedApkComponent)

				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: nil, // No OS detected
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "apk-tools@2.14.10-r4",
								Name:       "apk-tools",
								Version:    "2.14.10-r4",
								Arch:       "aarch64",
								SrcName:    "apk-tools",
								SrcVersion: "2.14.10-r4",
								Licenses:   []string{"GPL-2.0-only"},
								Identifier: ftypes.PkgIdentifier{
									PURL: apkToolsComponent.PkgIdentifier.PURL,
								},
							},
							{
								ID:         "busybox@1.37.0-r42",
								Name:       "busybox",
								Version:    "1.37.0-r42",
								Arch:       "aarch64",
								SrcName:    "busybox",
								SrcVersion: "1.37.0-r42",
								Licenses:   []string{"GPL-2.0-only"},
								Identifier: ftypes.PkgIdentifier{
									PURL: busyboxComponent.PkgIdentifier.PURL,
								},
							},
							{
								ID:         "ca-certificates-bundle@20241121-r42",
								Name:       "ca-certificates-bundle",
								Version:    "20241121-r42",
								Arch:       "aarch64",
								SrcName:    "ca-certificates-bundle",
								SrcVersion: "20241121-r42",
								Licenses:   []string{"MPL-2.0"},
								Identifier: ftypes.PkgIdentifier{
									PURL: caCertificatesComponent.PkgIdentifier.PURL,
								},
							},
							{
								ID:         "orphaned-package@1.0.0",
								Name:       "orphaned-package",
								Version:    "1.0.0",
								Arch:       "aarch64",
								SrcName:    "orphaned-package",
								SrcVersion: "1.0.0",
								Licenses:   []string{"MIT"},
								Identifier: ftypes.PkgIdentifier{
									PURL: orphanedApkComponent.PkgIdentifier.PURL,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "rpm package",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-multiple-os-types"
				bom.Version = 1

				// Add RPM package
				bom.AddComponent(rpmTestComponent)

				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: nil, // No OS detected
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "rpm-package@2.0.0",
								Name:       "rpm-package",
								Version:    "2.0.0",
								SrcName:    "rpm-package",
								SrcVersion: "2.0.0",
								Licenses:   []string{"GPL-2.0"},
								Identifier: ftypes.PkgIdentifier{
									PURL: rpmTestComponent.PkgIdentifier.PURL,
								},
								BuildInfo: &ftypes.BuildInfo{
									ContentSets: []string{
										"rhel-9-for-aarch64-appstream-rpms",
										"rhel-9-for-aarch64-appstream-source-rpms",
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "deb packages with repository class",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-repository-class"
				bom.Version = 1

				bom.AddComponent(dockerCEComponent)
				bom.AddComponent(libc6Component)
				bom.AddComponent(zlib1gComponent)

				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: nil, // No OS detected
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "docker-ce@27.3.1-1",
								Name:       "docker-ce",
								Version:    "27.3.1-1",
								SrcName:    "docker-ce",
								SrcVersion: "27.3.1-1",
								Identifier: ftypes.PkgIdentifier{
									PURL: dockerCEComponent.PkgIdentifier.PURL,
								},
								Repository: ftypes.PackageRepository{
									Class: ftypes.RepositoryClassThirdParty,
								},
							},
							{
								ID:         "libc6@2.36-9",
								Name:       "libc6",
								Version:    "2.36-9",
								SrcName:    "libc6",
								SrcVersion: "2.36-9",
								Identifier: ftypes.PkgIdentifier{
									PURL: libc6Component.PkgIdentifier.PURL,
								},
								Repository: ftypes.PackageRepository{
									Class: ftypes.RepositoryClassOfficial,
								},
							},
							{
								ID:         "zlib1g@1.2.13",
								Name:       "zlib1g",
								Version:    "1.2.13",
								SrcName:    "zlib1g",
								SrcVersion: "1.2.13",
								Identifier: ftypes.PkgIdentifier{
									PURL: zlib1gComponent.PkgIdentifier.PURL,
								},
								// Invalid class is dropped
								Repository: ftypes.PackageRepository{},
							},
						},
					},
				},
			},
		},
		{
			name: "multiple OS package types keep one type and still scan language packages",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-multiple-os-types"
				bom.Version = 1

				// Add APK package
				bom.AddComponent(apkToolsComponent)

				// Add RPM package
				bom.AddComponent(rpmTestComponent)

				// Add orphan language package (must remain scannable)
				bom.AddComponent(orphanedComposerComponent)

				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: nil,
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "apk-tools@2.14.10-r4",
								Name:       "apk-tools",
								Version:    "2.14.10-r4",
								Arch:       "aarch64",
								SrcName:    "apk-tools",
								SrcVersion: "2.14.10-r4",
								Licenses:   []string{"GPL-2.0-only"},
								Identifier: ftypes.PkgIdentifier{
									PURL: apkToolsComponent.PkgIdentifier.PURL,
								},
							},
						},
					},
				},
				Applications: []ftypes.Application{
					{
						Type: ftypes.Composer,
						Packages: ftypes.Packages{
							{
								ID:      "pear/log@1.13.1",
								Name:    "pear/log",
								Version: "1.13.1",
								Identifier: ftypes.PkgIdentifier{
									PURL: orphanedComposerComponent.PkgIdentifier.PURL,
								},
							},
						},
					},
				},
			},
		},
		{
			name: "empty BOM should have no packages",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-empty"
				bom.Version = 1
				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: nil,
				},
			},
		},
		{
			name: "mixed OS packages (in-graph and out-of-graph) should be merged",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				bom.SerialNumber = "test-mixed-os-packages"
				bom.Version = 1

				// Add OS component
				bom.AddComponent(wolfiOSComponent)

				// Add OS packages - busybox is connected to OS (in-graph)
				bom.AddComponent(busyboxComponent)
				// Add orphaned package not connected to OS (out-of-graph)
				bom.AddComponent(orphanedApkComponent)

				// Create relationship between OS and busybox only
				bom.AddRelationship(wolfiOSComponent, busyboxComponent, core.RelationshipContains)
				// orphanedApkComponent is not connected to OS component

				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: &ftypes.OS{
						Family: ftypes.Wolfi,
						Name:   "20230201",
					},
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "busybox@1.37.0-r42",
								Name:       "busybox",
								Version:    "1.37.0-r42",
								Arch:       "aarch64",
								SrcName:    "busybox",
								SrcVersion: "1.37.0-r42",
								Licenses:   []string{"GPL-2.0-only"},
								Identifier: ftypes.PkgIdentifier{
									PURL: busyboxComponent.PkgIdentifier.PURL,
								},
							},
							{
								ID:         "orphaned-package@1.0.0",
								Name:       "orphaned-package",
								Version:    "1.0.0",
								Arch:       "aarch64",
								SrcName:    "orphaned-package",
								SrcVersion: "1.0.0",
								Licenses:   []string{"MIT"},
								Identifier: ftypes.PkgIdentifier{
									PURL: orphanedApkComponent.PkgIdentifier.PURL,
								},
							},
						},
					},
				},
			},
		},
		{
			// Properties of other tools may have the names of Trivy properties, but they are not Trivy metadata.
			// Read as Trivy properties, they would break decoding ("SrcEpoch") or override the decoded fields.
			name: "external properties with the names of Trivy properties should be ignored",
			setupBOM: func() *core.BOM {
				bom := core.NewBOM(core.Options{})
				root := &core.Component{
					Root: true,
					Type: core.TypeContainerImage,
					Name: "alpine:3.20",
					Properties: core.Properties{
						{
							Name:     core.PropertyImageID,
							Value:    "sha256:external",
							External: true,
						},
					},
				}
				osPkg := &core.Component{
					Type:    core.TypeLibrary,
					Name:    "busybox",
					Version: "1.37.0-r42",
					PkgIdentifier: ftypes.PkgIdentifier{
						PURL: busyboxComponent.PkgIdentifier.PURL,
					},
					Files: []core.File{
						{
							Digests: []digest.SourcedDigest{
								{
									Digest: "sha1:1ff2cf7a0a53c1e83c8649f27b95aaa07bd4a83e",
									Source: digest.SourceSBOM,
								},
							},
						},
					},
					Properties: core.Properties{
						{
							Name:     core.PropertyPkgID,
							Value:    "external-id",
							External: true,
						},
						{
							Name:     core.PropertySourcedDigest,
							Value:    "external:sha1:1ff2cf7a0a53c1e83c8649f27b95aaa07bd4a83e",
							External: true,
						},
						{
							Name:     core.PropertySrcEpoch,
							Value:    "unknown",
							External: true,
						},
					},
				}
				app := &core.Component{
					Type: core.TypeApplication,
					Name: "package-lock.json",
					Properties: core.Properties{
						{
							Name:  core.PropertyType,
							Value: string(ftypes.Npm),
						},
						{
							Name:     core.PropertyType,
							Value:    string(ftypes.Pip),
							External: true,
						},
					},
				}
				lib := &core.Component{
					Type:    core.TypeLibrary,
					Name:    "lodash",
					Version: "4.17.21",
					PkgIdentifier: ftypes.PkgIdentifier{
						PURL: &packageurl.PackageURL{
							Type:    packageurl.TypeNPM,
							Name:    "lodash",
							Version: "4.17.21",
						},
					},
				}

				osComponent := &core.Component{
					Type:    core.TypeOS,
					Name:    "wolfi",
					Version: "20230201",
				}

				bom.AddComponent(root)
				bom.AddRelationship(root, osComponent, core.RelationshipContains)
				bom.AddRelationship(osComponent, osPkg, core.RelationshipContains)
				bom.AddRelationship(root, app, core.RelationshipContains)
				bom.AddRelationship(app, lib, core.RelationshipContains)
				return bom
			},
			wantSBOM: types.SBOM{
				Metadata: types.Metadata{
					OS: &ftypes.OS{
						Family: ftypes.Wolfi,
						Name:   "20230201",
					},
				},
				Packages: []ftypes.PackageInfo{
					{
						Packages: ftypes.Packages{
							{
								ID:         "busybox@1.37.0-r42",
								Name:       "busybox",
								Version:    "1.37.0-r42",
								Arch:       "aarch64",
								SrcName:    "busybox",
								SrcVersion: "1.37.0-r42",
								Identifier: ftypes.PkgIdentifier{
									PURL: busyboxComponent.PkgIdentifier.PURL,
								},
								Digest: "sha1:1ff2cf7a0a53c1e83c8649f27b95aaa07bd4a83e",
								Digests: []digest.SourcedDigest{
									{
										Digest: "sha1:1ff2cf7a0a53c1e83c8649f27b95aaa07bd4a83e",
										Source: digest.SourceSBOM,
									},
								},
							},
						},
					},
				},
				Applications: []ftypes.Application{
					{
						Type:     ftypes.Npm,
						FilePath: "package-lock.json",
						Packages: ftypes.Packages{
							{
								ID:      "lodash@4.17.21",
								Name:    "lodash",
								Version: "4.17.21",
								Identifier: ftypes.PkgIdentifier{
									PURL: &packageurl.PackageURL{
										Type:    packageurl.TypeNPM,
										Name:    "lodash",
										Version: "4.17.21",
									},
								},
							},
						},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bom := tt.setupBOM()
			decoder := sbomio.NewDecoder(bom)
			var gotSBOM types.SBOM

			err := decoder.Decode(t.Context(), &gotSBOM)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			// Set BOM for comparison (it's set by the decoder)
			tt.wantSBOM.BOM = gotSBOM.BOM

			// Compare the entire SBOM structure
			assert.EqualExportedValues(t, tt.wantSBOM, gotSBOM)
		})
	}
}
