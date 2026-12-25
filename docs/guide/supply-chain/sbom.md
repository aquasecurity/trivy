# SBOM

## Generating

Trivy can generate the following SBOM formats.

- [CycloneDX](#cyclonedx)
- [SPDX](#spdx)
- [SPDX 3.0](#spdx-30)

### CLI commands
To generate SBOM, you can use the `--format` option for each subcommand such as `image`, `fs` and `vm`.

```
$ trivy image --format spdx-json --output result.json alpine:3.15
```


```
$ trivy fs --format cyclonedx --output result.json /app/myproject
```

<details>
<summary>Result</summary>

```
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.3",
  "serialNumber": "urn:uuid:2be5773d-7cd3-4b4b-90a5-e165474ddace",
  "version": 1,
  "metadata": {
    "timestamp": "2022-02-22T15:11:40.270597Z",
    "tools": [
      {
        "vendor": "aquasecurity",
        "name": "trivy",
        "version": "dev"
      }
    ],
    "component": {
      "bom-ref": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "type": "container",
      "name": "alpine:3.15",
      "version": "",
      "purl": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "properties": [
        {
          "name": "aquasecurity:trivy:SchemaVersion",
          "value": "2"
        },
        {
          "name": "aquasecurity:trivy:ImageID",
          "value": "sha256:c059bfaa849c4d8e4aecaeb3a10c2d9b3d85f5165c66ad3a4d937758128c4d18"
        },
        {
          "name": "aquasecurity:trivy:RepoDigest",
          "value": "alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300"
        },
        {
          "name": "aquasecurity:trivy:DiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        },
        {
          "name": "aquasecurity:trivy:RepoTag",
          "value": "alpine:3.15"
        }
      ]
    }
  },
  "components": [
    {
      "bom-ref": "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
      "type": "library",
      "name": "alpine-baselayout",
      "version": "3.2.0-r18",
      "licenses": [
        {
          "expression": "GPL-2.0-only"
        }
      ],
      "purl": "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:SrcName",
          "value": "alpine-baselayout"
        },
        {
          "name": "aquasecurity:trivy:SrcVersion",
          "value": "3.2.0-r18"
        },
        {
          "name": "aquasecurity:trivy:LayerDigest",
          "value": "sha256:59bf1c3509f33515622619af21ed55bbe26d24913cedbca106468a5fb37a50c3"
        },
        {
          "name": "aquasecurity:trivy:LayerDiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        }
      ]
    },
    ...(snip)...
    {
      "bom-ref": "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0",
      "type": "library",
      "name": "zlib",
      "version": "1.2.11-r3",
      "licenses": [
        {
          "expression": "Zlib"
        }
      ],
      "purl": "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:SrcName",
          "value": "zlib"
        },
        {
          "name": "aquasecurity:trivy:SrcVersion",
          "value": "1.2.11-r3"
        },
        {
          "name": "aquasecurity:trivy:LayerDigest",
          "value": "sha256:59bf1c3509f33515622619af21ed55bbe26d24913cedbca106468a5fb37a50c3"
        },
        {
          "name": "aquasecurity:trivy:LayerDiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        }
      ]
    },
    {
      "bom-ref": "3da6a469-964d-4b4e-b67d-e94ec7c88d37",
      "type": "operating-system",
      "name": "alpine",
      "version": "3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:Type",
          "value": "alpine"
        },
        {
          "name": "aquasecurity:trivy:Class",
          "value": "os-pkgs"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "3da6a469-964d-4b4e-b67d-e94ec7c88d37",
      "dependsOn": [
        "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
        "pkg:apk/alpine/alpine-keys@2.4-r1?distro=3.15.0",
        "pkg:apk/alpine/apk-tools@2.12.7-r3?distro=3.15.0",
        "pkg:apk/alpine/busybox@1.34.1-r3?distro=3.15.0",
        "pkg:apk/alpine/ca-certificates-bundle@20191127-r7?distro=3.15.0",
        "pkg:apk/alpine/libc-utils@0.7.2-r3?distro=3.15.0",
        "pkg:apk/alpine/libcrypto1.1@1.1.1l-r7?distro=3.15.0",
        "pkg:apk/alpine/libretls@3.3.4-r2?distro=3.15.0",
        "pkg:apk/alpine/libssl1.1@1.1.1l-r7?distro=3.15.0",
        "pkg:apk/alpine/musl@1.2.2-r7?distro=3.15.0",
        "pkg:apk/alpine/musl-utils@1.2.2-r7?distro=3.15.0",
        "pkg:apk/alpine/scanelf@1.3.3-r0?distro=3.15.0",
        "pkg:apk/alpine/ssl_client@1.34.1-r3?distro=3.15.0",
        "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0"
      ]
    },
    {
      "ref": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "dependsOn": [
        "3da6a469-964d-4b4e-b67d-e94ec7c88d37"
      ]
    }
  ]
}

```

</details>

### Supported packages
Trivy supports the following packages.

- [OS packages][os_packages]
- [Language-specific packages][language_packages]

Trivy has a specific logic for package detection.
See the [package detection](../scanner/vulnerability.md#package-detection) section for more information.

### Formats
#### CycloneDX
Trivy can generate SBOM in the [CycloneDX][cyclonedx] format.
Note that XML format is not supported at the moment.

You can use the regular subcommands (like `image`, `fs` and `rootfs`) and specify `cyclonedx` with the `--format` option.

CycloneDX can represent either or both SBOM or BOV.

- [Software Bill of Materials (SBOM)][sbom]
- [Bill of Vulnerabilities (BOV)][bov]

By default, `--format cyclonedx` represents SBOM and doesn't include vulnerabilities in the CycloneDX output.

```
$ trivy image --format cyclonedx --output result.json alpine:3.15
2022-07-19T07:47:27.624Z        INFO    "--format cyclonedx" disables security scanning. Specify "--scanners vuln" explicitly if you want to include vulnerabilities in the CycloneDX report.
```

<details>
<summary>Result</summary>

```
$ cat result.json | jq .
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:2be5773d-7cd3-4b4b-90a5-e165474ddace",
  "version": 1,
  "metadata": {
    "timestamp": "2022-02-22T15:11:40.270597Z",
    "tools": {
      "components": [
        {
          "type": "application",
          "group": "aquasecurity",
          "name": "trivy",
          "version": "dev"
        }
      ]
    },
    "component": {
      "bom-ref": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "type": "container",
      "name": "alpine:3.15",
      "version": "",
      "purl": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "properties": [
        {
          "name": "aquasecurity:trivy:SchemaVersion",
          "value": "2"
        },
        {
          "name": "aquasecurity:trivy:ImageID",
          "value": "sha256:c059bfaa849c4d8e4aecaeb3a10c2d9b3d85f5165c66ad3a4d937758128c4d18"
        },
        {
          "name": "aquasecurity:trivy:RepoDigest",
          "value": "alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300"
        },
        {
          "name": "aquasecurity:trivy:DiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        },
        {
          "name": "aquasecurity:trivy:RepoTag",
          "value": "alpine:3.15"
        }
      ]
    }
  },
  "components": [
    {
      "bom-ref": "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
      "type": "library",
      "name": "alpine-baselayout",
      "version": "3.2.0-r18",
      "licenses": [
        {
          "expression": "GPL-2.0-only"
        }
      ],
      "purl": "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:SrcName",
          "value": "alpine-baselayout"
        },
        {
          "name": "aquasecurity:trivy:SrcVersion",
          "value": "3.2.0-r18"
        },
        {
          "name": "aquasecurity:trivy:LayerDigest",
          "value": "sha256:59bf1c3509f33515622619af21ed55bbe26d24913cedbca106468a5fb37a50c3"
        },
        {
          "name": "aquasecurity:trivy:LayerDiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        }
      ]
    },
    ...(snip)...
    {
      "bom-ref": "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0",
      "type": "library",
      "name": "zlib",
      "version": "1.2.11-r3",
      "licenses": [
        {
          "expression": "Zlib"
        }
      ],
      "purl": "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:SrcName",
          "value": "zlib"
        },
        {
          "name": "aquasecurity:trivy:SrcVersion",
          "value": "1.2.11-r3"
        },
        {
          "name": "aquasecurity:trivy:LayerDigest",
          "value": "sha256:59bf1c3509f33515622619af21ed55bbe26d24913cedbca106468a5fb37a50c3"
        },
        {
          "name": "aquasecurity:trivy:LayerDiffID",
          "value": "sha256:8d3ac3489996423f53d6087c81180006263b79f206d3fdec9e66f0e27ceb8759"
        }
      ]
    },
    {
      "bom-ref": "3da6a469-964d-4b4e-b67d-e94ec7c88d37",
      "type": "operating-system",
      "name": "alpine",
      "version": "3.15.0",
      "properties": [
        {
          "name": "aquasecurity:trivy:Type",
          "value": "alpine"
        },
        {
          "name": "aquasecurity:trivy:Class",
          "value": "os-pkgs"
        }
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "3da6a469-964d-4b4e-b67d-e94ec7c88d37",
      "dependsOn": [
        "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?distro=3.15.0",
        "pkg:apk/alpine/alpine-keys@2.4-r1?distro=3.15.0",
        "pkg:apk/alpine/apk-tools@2.12.7-r3?distro=3.15.0",
        "pkg:apk/alpine/busybox@1.34.1-r3?distro=3.15.0",
        "pkg:apk/alpine/ca-certificates-bundle@20191127-r7?distro=3.15.0",
        "pkg:apk/alpine/libc-utils@0.7.2-r3?distro=3.15.0",
        "pkg:apk/alpine/libcrypto1.1@1.1.1l-r7?distro=3.15.0",
        "pkg:apk/alpine/libretls@3.3.4-r2?distro=3.15.0",
        "pkg:apk/alpine/libssl1.1@1.1.1l-r7?distro=3.15.0",
        "pkg:apk/alpine/musl@1.2.2-r7?distro=3.15.0",
        "pkg:apk/alpine/musl-utils@1.2.2-r7?distro=3.15.0",
        "pkg:apk/alpine/scanelf@1.3.3-r0?distro=3.15.0",
        "pkg:apk/alpine/ssl_client@1.34.1-r3?distro=3.15.0",
        "pkg:apk/alpine/zlib@1.2.11-r3?distro=3.15.0"
      ]
    },
    {
      "ref": "pkg:oci/alpine@sha256:21a3deaa0d32a8057914f36584b5288d2e5ecc984380bc0118285c70fa8c9300?repository_url=index.docker.io%2Flibrary%2Falpine&arch=amd64",
      "dependsOn": [
        "3da6a469-964d-4b4e-b67d-e94ec7c88d37"
      ]
    }
  ],
  "vulnerabilities": [
    {
      "id": "CVE-2021-42386",
      "source": {
        "name": "alpine",
        "url": "https://secdb.alpinelinux.org/"
      },
      "ratings": [
        {
          "source": {
            "name": "nvd"
          },
          "score": 7.2,
          "severity": "high",
          "method": "CVSSv31",
          "vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
        },
        {
          "source": {
            "name": "nvd"
          },
          "score": 6.5,
          "severity": "medium",
          "method": "CVSSv2",
          "vector": "AV:N/AC:L/Au:S/C:P/I:P/A:P"
        },
        {
          "source": {
            "name": "redhat"
          },
          "score": 6.6,
          "severity": "medium",
          "method": "CVSSv31",
          "vector": "CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H"
        }
      ],
      "cwes": [
        416
      ],
      "description": "A use-after-free in Busybox's awk applet leads to denial of service and possibly code execution when processing a crafted awk pattern in the nvalloc function",
      "advisories": [
        {
          "url": "https://access.redhat.com/security/cve/CVE-2021-42386"
        },
        {
          "url": "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-42386"
        }
      ],
      "published": "2021-11-15 21:15:00 +0000 UTC",
      "updated": "2022-01-04 17:14:00 +0000 UTC",
      "affects": [
        {
          "ref": "pkg:apk/alpine/busybox@1.33.1-r3?distro=3.14.2"
        },
        {
          "ref": "pkg:apk/alpine/ssl_client@1.33.1-r3?distro=3.14.2"
        }
      ]
    }
  ]
}

```

</details>

If you want to include vulnerabilities, you can enable vulnerability scanning via `--scanners vuln`.

```
$ trivy image --scanners vuln --format cyclonedx --output result.json alpine:3.15
```

For container images, the CycloneDX output can also carry a [Cryptography Bill of Materials (CBOM)][cbom] with the certificates and keys found in the image.
See [here](../scanner/crypto.md) for the detail.

```
$ trivy image --scanners crypto --format cyclonedx --output result.json alpine:3.15
```

#### SPDX
Trivy can generate SBOM in the [SPDX][spdx] format.

You can use the regular subcommands (like `image`, `fs` and `rootfs`) and specify `spdx` or `spdx-json` with the `--format` option.
Both formats are SPDX 2.3.
For SPDX 3.0, see [SPDX 3.0](#spdx-30).

```
$ trivy image --format spdx --output result.spdx alpine:3.15
```

<details>
<summary>Result</summary>

```spdx
SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: alpine:3.15
DocumentNamespace: http://trivy.dev/container_image/alpine:3.15-12db86e1-4aa4-40ec-900b-5aaa5d82461b
Creator: Organization: aquasecurity
Creator: Tool: trivy-0.58.0
Created: 2025-02-11T07:43:38Z

##### Package: alpine:3.15

PackageName: alpine:3.15
SPDXID: SPDXRef-ContainerImage-d8b2a386253047e7
PackageDownloadLocation: NONE
PrimaryPackagePurpose: CONTAINER
FilesAnalyzed: false
ExternalRef: PACKAGE-MANAGER purl pkg:oci/alpine@sha256%3A19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864?arch=amd64&repository_url=index.docker.io%2Flibrary%2Falpine

##### Package: alpine

PackageName: alpine
SPDXID: SPDXRef-OperatingSystem-c24750c3b737d897
PackageVersion: 3.15.11
PackageDownloadLocation: NONE
PrimaryPackagePurpose: OPERATING-SYSTEM
FilesAnalyzed: false

##### Package: libretls

PackageName: libretls
SPDXID: SPDXRef-Package-343391d704e00fbd
PackageVersion: 3.3.4-r3
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 67dfefe5456c45192b60d76ade98c501b0ae814f
PackageSourceInfo: built package from: libretls 3.3.4-r3
PackageLicenseConcluded: ISC AND BSD-3-Clause AND MIT
PackageLicenseDeclared: ISC AND BSD-3-Clause AND MIT
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/libretls@3.3.4-r3?arch=x86_64&distro=3.15.11

##### Package: libc-utils

PackageName: libc-utils
SPDXID: SPDXRef-Package-43343abe5c1a0439
PackageVersion: 0.7.2-r3
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 798de3ebb57f3e28f408080746935f213a099722
PackageSourceInfo: built package from: libc-dev 0.7.2-r3
PackageLicenseConcluded: BSD-2-Clause AND BSD-3-Clause
PackageLicenseDeclared: BSD-2-Clause AND BSD-3-Clause
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/libc-utils@0.7.2-r3?arch=x86_64&distro=3.15.11

##### Package: alpine-baselayout

PackageName: alpine-baselayout
SPDXID: SPDXRef-Package-64b7e662458dcd5f
PackageVersion: 3.2.0-r18
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 132992eab020986b3b5d886a77212889680467a0
PackageSourceInfo: built package from: alpine-baselayout 3.2.0-r18
PackageLicenseConcluded: GPL-2.0-only
PackageLicenseDeclared: GPL-2.0-only
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/alpine-baselayout@3.2.0-r18?arch=x86_64&distro=3.15.11

##### Package: busybox

PackageName: busybox
SPDXID: SPDXRef-Package-6c7c9dac75e301b7
PackageVersion: 1.34.1-r7
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 21f9265e7a34c795fba4e99c8ae37b57f31cd1a2
PackageSourceInfo: built package from: busybox 1.34.1-r7
PackageLicenseConcluded: GPL-2.0-only
PackageLicenseDeclared: GPL-2.0-only
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/busybox@1.34.1-r7?arch=x86_64&distro=3.15.11

##### Package: ca-certificates-bundle

PackageName: ca-certificates-bundle
SPDXID: SPDXRef-Package-702c9bf0cfddb42e
PackageVersion: 20230506-r0
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 99894c0b834a3f5955e6e5d5f0d804943f05ff52
PackageSourceInfo: built package from: ca-certificates 20230506-r0
PackageLicenseConcluded: MPL-2.0 AND MIT
PackageLicenseDeclared: MPL-2.0 AND MIT
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/ca-certificates-bundle@20230506-r0?arch=x86_64&distro=3.15.11

##### Package: musl-utils

PackageName: musl-utils
SPDXID: SPDXRef-Package-92eb9ab29b057905
PackageVersion: 1.2.2-r9
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: f69aa6d6a57c90358005ce61ccb4ad96cdc303f4
PackageSourceInfo: built package from: musl 1.2.2-r9
PackageLicenseConcluded: MIT AND BSD-3-Clause AND GPL-2.0-or-later
PackageLicenseDeclared: MIT AND BSD-3-Clause AND GPL-2.0-or-later
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/musl-utils@1.2.2-r9?arch=x86_64&distro=3.15.11

##### Package: scanelf

PackageName: scanelf
SPDXID: SPDXRef-Package-988bca2f70cf58f6
PackageVersion: 1.3.3-r0
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: d7f7590e450870a4f79671c2369b31b5bb07349a
PackageSourceInfo: built package from: pax-utils 1.3.3-r0
PackageLicenseConcluded: GPL-2.0-only
PackageLicenseDeclared: GPL-2.0-only
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/scanelf@1.3.3-r0?arch=x86_64&distro=3.15.11

##### Package: apk-tools

PackageName: apk-tools
SPDXID: SPDXRef-Package-aa2e51a695e95cb9
PackageVersion: 2.12.7-r3
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: ddf3ddf8545768bc323649559feaae1560f29273
PackageSourceInfo: built package from: apk-tools 2.12.7-r3
PackageLicenseConcluded: GPL-2.0-only
PackageLicenseDeclared: GPL-2.0-only
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/apk-tools@2.12.7-r3?arch=x86_64&distro=3.15.11

##### Package: libcrypto1.1

PackageName: libcrypto1.1
SPDXID: SPDXRef-Package-ba5f079c5c32fc8
PackageVersion: 1.1.1w-r1
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: e378634f5c8af32ca75ac56f41ecf4e8d49584a0
PackageSourceInfo: built package from: openssl 1.1.1w-r1
PackageLicenseConcluded: OpenSSL
PackageLicenseDeclared: OpenSSL
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/libcrypto1.1@1.1.1w-r1?arch=x86_64&distro=3.15.11

##### Package: alpine-keys

PackageName: alpine-keys
SPDXID: SPDXRef-Package-be18726b6be779d1
PackageVersion: 2.4-r1
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 903176b2d2a8ddefd1ba6940f19ad17c2c1d4aff
PackageSourceInfo: built package from: alpine-keys 2.4-r1
PackageLicenseConcluded: MIT
PackageLicenseDeclared: MIT
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/alpine-keys@2.4-r1?arch=x86_64&distro=3.15.11

##### Package: ssl_client

PackageName: ssl_client
SPDXID: SPDXRef-Package-d9ad92ed9413c93b
PackageVersion: 1.34.1-r7
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: dddfa62dd51bd8807ee1d8660e860574a9dd78ed
PackageSourceInfo: built package from: busybox 1.34.1-r7
PackageLicenseConcluded: GPL-2.0-only
PackageLicenseDeclared: GPL-2.0-only
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/ssl_client@1.34.1-r7?arch=x86_64&distro=3.15.11

##### Package: musl

PackageName: musl
SPDXID: SPDXRef-Package-ee9b5186331e7a76
PackageVersion: 1.2.2-r9
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 7ebdef6cf7f9b58c0e213b333db946d22b00b777
PackageSourceInfo: built package from: musl 1.2.2-r9
PackageLicenseConcluded: MIT
PackageLicenseDeclared: MIT
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/musl@1.2.2-r9?arch=x86_64&distro=3.15.11

##### Package: libssl1.1

PackageName: libssl1.1
SPDXID: SPDXRef-Package-f00669065070476c
PackageVersion: 1.1.1w-r1
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: 9306ed15b3bdfc7553d5c14c472d87a41fef8541
PackageSourceInfo: built package from: openssl 1.1.1w-r1
PackageLicenseConcluded: OpenSSL
PackageLicenseDeclared: OpenSSL
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/libssl1.1@1.1.1w-r1?arch=x86_64&distro=3.15.11

##### Package: zlib

PackageName: zlib
SPDXID: SPDXRef-Package-fcb106f21773cad3
PackageVersion: 1.2.12-r3
PackageSupplier: NOASSERTION
PackageDownloadLocation: NONE
PrimaryPackagePurpose: LIBRARY
FilesAnalyzed: false
PackageChecksum: SHA1: ab98d0416bf1dcd245c7b0800f99cbceacfa48b3
PackageSourceInfo: built package from: zlib 1.2.12-r3
PackageLicenseConcluded: Zlib
PackageLicenseDeclared: Zlib
ExternalRef: PACKAGE-MANAGER purl pkg:apk/alpine/zlib@1.2.12-r3?arch=x86_64&distro=3.15.11

##### Relationships

Relationship: SPDXRef-ContainerImage-d8b2a386253047e7 CONTAINS SPDXRef-OperatingSystem-c24750c3b737d897
Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-ContainerImage-d8b2a386253047e7
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-343391d704e00fbd
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-43343abe5c1a0439
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-64b7e662458dcd5f
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-6c7c9dac75e301b7
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-702c9bf0cfddb42e
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-92eb9ab29b057905
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-988bca2f70cf58f6
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-aa2e51a695e95cb9
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-ba5f079c5c32fc8
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-be18726b6be779d1
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-d9ad92ed9413c93b
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-f00669065070476c
Relationship: SPDXRef-OperatingSystem-c24750c3b737d897 CONTAINS SPDXRef-Package-fcb106f21773cad3
Relationship: SPDXRef-Package-343391d704e00fbd DEPENDS_ON SPDXRef-Package-702c9bf0cfddb42e
Relationship: SPDXRef-Package-343391d704e00fbd DEPENDS_ON SPDXRef-Package-ba5f079c5c32fc8
Relationship: SPDXRef-Package-343391d704e00fbd DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-343391d704e00fbd DEPENDS_ON SPDXRef-Package-f00669065070476c
Relationship: SPDXRef-Package-43343abe5c1a0439 DEPENDS_ON SPDXRef-Package-92eb9ab29b057905
Relationship: SPDXRef-Package-64b7e662458dcd5f DEPENDS_ON SPDXRef-Package-6c7c9dac75e301b7
Relationship: SPDXRef-Package-64b7e662458dcd5f DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-6c7c9dac75e301b7 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-92eb9ab29b057905 DEPENDS_ON SPDXRef-Package-988bca2f70cf58f6
Relationship: SPDXRef-Package-92eb9ab29b057905 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-988bca2f70cf58f6 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-aa2e51a695e95cb9 DEPENDS_ON SPDXRef-Package-702c9bf0cfddb42e
Relationship: SPDXRef-Package-aa2e51a695e95cb9 DEPENDS_ON SPDXRef-Package-ba5f079c5c32fc8
Relationship: SPDXRef-Package-aa2e51a695e95cb9 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-aa2e51a695e95cb9 DEPENDS_ON SPDXRef-Package-f00669065070476c
Relationship: SPDXRef-Package-aa2e51a695e95cb9 DEPENDS_ON SPDXRef-Package-fcb106f21773cad3
Relationship: SPDXRef-Package-ba5f079c5c32fc8 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-d9ad92ed9413c93b DEPENDS_ON SPDXRef-Package-343391d704e00fbd
Relationship: SPDXRef-Package-d9ad92ed9413c93b DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-f00669065070476c DEPENDS_ON SPDXRef-Package-ba5f079c5c32fc8
Relationship: SPDXRef-Package-f00669065070476c DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
Relationship: SPDXRef-Package-fcb106f21773cad3 DEPENDS_ON SPDXRef-Package-ee9b5186331e7a76
```

</details>

```
$ trivy image --format spdx-json --output result.spdx alpine:3.15
```

<details>
<summary>Result</summary>

```json
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "alpine:3.15",
  "documentNamespace": "http://trivy.dev/container_image/alpine:3.15-bbe0096f-0ed0-47b4-bbea-82121a9201f1",
  "creationInfo": {
    "creators": [
      "Organization: aquasecurity",
      "Tool: trivy-0.58.0"
    ],
    "created": "2025-02-13T12:22:22Z"
  },
  "packages": [
    {
      "name": "alpine:3.15",
      "SPDXID": "SPDXRef-ContainerImage-d8b2a386253047e7",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:oci/alpine@sha256%3A19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864?arch=amd64\u0026repository_url=index.docker.io%2Flibrary%2Falpine"
        }
      ],
      "primaryPackagePurpose": "CONTAINER",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "DiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "ImageID: sha256:32b91e3161c8fc2e3baf2732a594305ca5093c82ff4e0c9f6ebbd2a879468e1d"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "RepoDigest: alpine@sha256:19b4bcc4f60e99dd5ebdca0cbce22c503bbcff197549d7e19dab4f22254dc864"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "RepoTag: alpine:3.15"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "SchemaVersion: 2"
        }
      ]
    },
    {
      "name": "alpine-baselayout",
      "SPDXID": "SPDXRef-Package-64b7e662458dcd5f",
      "versionInfo": "3.2.0-r18",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "132992eab020986b3b5d886a77212889680467a0"
        }
      ],
      "sourceInfo": "built package from: alpine-baselayout 3.2.0-r18",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/alpine-baselayout@3.2.0-r18?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: alpine-baselayout@3.2.0-r18"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "alpine-keys",
      "SPDXID": "SPDXRef-Package-be18726b6be779d1",
      "versionInfo": "2.4-r1",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "903176b2d2a8ddefd1ba6940f19ad17c2c1d4aff"
        }
      ],
      "sourceInfo": "built package from: alpine-keys 2.4-r1",
      "licenseConcluded": "MIT",
      "licenseDeclared": "MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/alpine-keys@2.4-r1?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: alpine-keys@2.4-r1"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "apk-tools",
      "SPDXID": "SPDXRef-Package-aa2e51a695e95cb9",
      "versionInfo": "2.12.7-r3",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "ddf3ddf8545768bc323649559feaae1560f29273"
        }
      ],
      "sourceInfo": "built package from: apk-tools 2.12.7-r3",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/apk-tools@2.12.7-r3?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: apk-tools@2.12.7-r3"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "busybox",
      "SPDXID": "SPDXRef-Package-6c7c9dac75e301b7",
      "versionInfo": "1.34.1-r7",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "21f9265e7a34c795fba4e99c8ae37b57f31cd1a2"
        }
      ],
      "sourceInfo": "built package from: busybox 1.34.1-r7",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/busybox@1.34.1-r7?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: busybox@1.34.1-r7"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "ca-certificates-bundle",
      "SPDXID": "SPDXRef-Package-702c9bf0cfddb42e",
      "versionInfo": "20230506-r0",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "99894c0b834a3f5955e6e5d5f0d804943f05ff52"
        }
      ],
      "sourceInfo": "built package from: ca-certificates 20230506-r0",
      "licenseConcluded": "MPL-2.0 AND MIT",
      "licenseDeclared": "MPL-2.0 AND MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/ca-certificates-bundle@20230506-r0?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: ca-certificates-bundle@20230506-r0"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "libc-utils",
      "SPDXID": "SPDXRef-Package-43343abe5c1a0439",
      "versionInfo": "0.7.2-r3",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "798de3ebb57f3e28f408080746935f213a099722"
        }
      ],
      "sourceInfo": "built package from: libc-dev 0.7.2-r3",
      "licenseConcluded": "BSD-2-Clause AND BSD-3-Clause",
      "licenseDeclared": "BSD-2-Clause AND BSD-3-Clause",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/libc-utils@0.7.2-r3?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: libc-utils@0.7.2-r3"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "libcrypto1.1",
      "SPDXID": "SPDXRef-Package-ba5f079c5c32fc8",
      "versionInfo": "1.1.1w-r1",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "e378634f5c8af32ca75ac56f41ecf4e8d49584a0"
        }
      ],
      "sourceInfo": "built package from: openssl 1.1.1w-r1",
      "licenseConcluded": "OpenSSL",
      "licenseDeclared": "OpenSSL",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/libcrypto1.1@1.1.1w-r1?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: libcrypto1.1@1.1.1w-r1"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "libretls",
      "SPDXID": "SPDXRef-Package-343391d704e00fbd",
      "versionInfo": "3.3.4-r3",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "67dfefe5456c45192b60d76ade98c501b0ae814f"
        }
      ],
      "sourceInfo": "built package from: libretls 3.3.4-r3",
      "licenseConcluded": "ISC AND BSD-3-Clause AND MIT",
      "licenseDeclared": "ISC AND BSD-3-Clause AND MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/libretls@3.3.4-r3?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: libretls@3.3.4-r3"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "libssl1.1",
      "SPDXID": "SPDXRef-Package-f00669065070476c",
      "versionInfo": "1.1.1w-r1",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "9306ed15b3bdfc7553d5c14c472d87a41fef8541"
        }
      ],
      "sourceInfo": "built package from: openssl 1.1.1w-r1",
      "licenseConcluded": "OpenSSL",
      "licenseDeclared": "OpenSSL",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/libssl1.1@1.1.1w-r1?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: libssl1.1@1.1.1w-r1"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "musl",
      "SPDXID": "SPDXRef-Package-ee9b5186331e7a76",
      "versionInfo": "1.2.2-r9",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "7ebdef6cf7f9b58c0e213b333db946d22b00b777"
        }
      ],
      "sourceInfo": "built package from: musl 1.2.2-r9",
      "licenseConcluded": "MIT",
      "licenseDeclared": "MIT",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/musl@1.2.2-r9?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: musl@1.2.2-r9"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "musl-utils",
      "SPDXID": "SPDXRef-Package-92eb9ab29b057905",
      "versionInfo": "1.2.2-r9",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "f69aa6d6a57c90358005ce61ccb4ad96cdc303f4"
        }
      ],
      "sourceInfo": "built package from: musl 1.2.2-r9",
      "licenseConcluded": "MIT AND BSD-3-Clause AND GPL-2.0-or-later",
      "licenseDeclared": "MIT AND BSD-3-Clause AND GPL-2.0-or-later",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/musl-utils@1.2.2-r9?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: musl-utils@1.2.2-r9"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "scanelf",
      "SPDXID": "SPDXRef-Package-988bca2f70cf58f6",
      "versionInfo": "1.3.3-r0",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "d7f7590e450870a4f79671c2369b31b5bb07349a"
        }
      ],
      "sourceInfo": "built package from: pax-utils 1.3.3-r0",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/scanelf@1.3.3-r0?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: scanelf@1.3.3-r0"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "ssl_client",
      "SPDXID": "SPDXRef-Package-d9ad92ed9413c93b",
      "versionInfo": "1.34.1-r7",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "dddfa62dd51bd8807ee1d8660e860574a9dd78ed"
        }
      ],
      "sourceInfo": "built package from: busybox 1.34.1-r7",
      "licenseConcluded": "GPL-2.0-only",
      "licenseDeclared": "GPL-2.0-only",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/ssl_client@1.34.1-r7?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: ssl_client@1.34.1-r7"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "zlib",
      "SPDXID": "SPDXRef-Package-fcb106f21773cad3",
      "versionInfo": "1.2.12-r3",
      "supplier": "NOASSERTION",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "checksums": [
        {
          "algorithm": "SHA1",
          "checksumValue": "ab98d0416bf1dcd245c7b0800f99cbceacfa48b3"
        }
      ],
      "sourceInfo": "built package from: zlib 1.2.12-r3",
      "licenseConcluded": "Zlib",
      "licenseDeclared": "Zlib",
      "externalRefs": [
        {
          "referenceCategory": "PACKAGE-MANAGER",
          "referenceType": "purl",
          "referenceLocator": "pkg:apk/alpine/zlib@1.2.12-r3?arch=x86_64\u0026distro=3.15.11"
        }
      ],
      "primaryPackagePurpose": "LIBRARY",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDiffID: sha256:2879a4821959ab702528e28a1c59cd26c4956112497f6d1dbfd86c8d88003983"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "LayerDigest: sha256:d078792c4f9122259f14b539315bd92cbd9490ed73e08255a08689122b143108"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgID: zlib@1.2.12-r3"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "PkgType: alpine"
        }
      ]
    },
    {
      "name": "alpine",
      "SPDXID": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "versionInfo": "3.15.11",
      "downloadLocation": "NONE",
      "filesAnalyzed": false,
      "primaryPackagePurpose": "OPERATING-SYSTEM",
      "annotations": [
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "Class: os-pkgs"
        },
        {
          "annotator": "Tool: trivy-0.58.0",
          "annotationDate": "2025-02-13T12:22:22Z",
          "annotationType": "OTHER",
          "comment": "Type: alpine"
        }
      ]
    }
  ],
  "relationships": [
    {
      "spdxElementId": "SPDXRef-ContainerImage-d8b2a386253047e7",
      "relatedSpdxElement": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-DOCUMENT",
      "relatedSpdxElement": "SPDXRef-ContainerImage-d8b2a386253047e7",
      "relationshipType": "DESCRIBES"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-343391d704e00fbd",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-43343abe5c1a0439",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-64b7e662458dcd5f",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-6c7c9dac75e301b7",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-702c9bf0cfddb42e",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-92eb9ab29b057905",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-988bca2f70cf58f6",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-aa2e51a695e95cb9",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-ba5f079c5c32fc8",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-be18726b6be779d1",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-d9ad92ed9413c93b",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-f00669065070476c",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-OperatingSystem-c24750c3b737d897",
      "relatedSpdxElement": "SPDXRef-Package-fcb106f21773cad3",
      "relationshipType": "CONTAINS"
    },
    {
      "spdxElementId": "SPDXRef-Package-343391d704e00fbd",
      "relatedSpdxElement": "SPDXRef-Package-702c9bf0cfddb42e",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-343391d704e00fbd",
      "relatedSpdxElement": "SPDXRef-Package-ba5f079c5c32fc8",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-343391d704e00fbd",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-343391d704e00fbd",
      "relatedSpdxElement": "SPDXRef-Package-f00669065070476c",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-43343abe5c1a0439",
      "relatedSpdxElement": "SPDXRef-Package-92eb9ab29b057905",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-64b7e662458dcd5f",
      "relatedSpdxElement": "SPDXRef-Package-6c7c9dac75e301b7",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-64b7e662458dcd5f",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-6c7c9dac75e301b7",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-92eb9ab29b057905",
      "relatedSpdxElement": "SPDXRef-Package-988bca2f70cf58f6",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-92eb9ab29b057905",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-988bca2f70cf58f6",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-aa2e51a695e95cb9",
      "relatedSpdxElement": "SPDXRef-Package-702c9bf0cfddb42e",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-aa2e51a695e95cb9",
      "relatedSpdxElement": "SPDXRef-Package-ba5f079c5c32fc8",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-aa2e51a695e95cb9",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-aa2e51a695e95cb9",
      "relatedSpdxElement": "SPDXRef-Package-f00669065070476c",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-aa2e51a695e95cb9",
      "relatedSpdxElement": "SPDXRef-Package-fcb106f21773cad3",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-ba5f079c5c32fc8",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-d9ad92ed9413c93b",
      "relatedSpdxElement": "SPDXRef-Package-343391d704e00fbd",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-d9ad92ed9413c93b",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-f00669065070476c",
      "relatedSpdxElement": "SPDXRef-Package-ba5f079c5c32fc8",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-f00669065070476c",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    },
    {
      "spdxElementId": "SPDXRef-Package-fcb106f21773cad3",
      "relatedSpdxElement": "SPDXRef-Package-ee9b5186331e7a76",
      "relationshipType": "DEPENDS_ON"
    }
  ]
}
```

</details>

#### SPDX 3.0

!!! warning "EXPERIMENTAL"
    This feature might change without preserving backwards compatibility.

Trivy can generate SBOM in the [SPDX 3.0][spdx3] format.
Specify `spdx3-json` with the `--format` option.
The `spdx` and `spdx-json` formats remain SPDX 2.3.

```
$ trivy image --format spdx3-json --output result.spdx3.json alpine:3.15
```

The output is a JSON-LD document with the SPDX 3.0.1 context and a flat `@graph` of elements.
It contains the packages, files, relationships, licenses, checksums and package URLs, as the SPDX 2.3 output does.
The `spdxId` of an element is `http://trivy.dev/<target type>/<target name>-<hash>#<element ID>`, e.g. `http://trivy.dev/container_image/alpine:3.15-6c3e1f0a9b2d4e57#Package-652652be8b6dd1b9`.
The hash is calculated from the packages, the relationships, the vulnerabilities detected in the packages and the Trivy version, so scanning the same target with the same content gives the same IDs, and a different content gives different IDs.
The characters that are not allowed in an IRI, such as spaces, `#` and `?` in the name of the target, are percent-encoded.
The element IDs of the packages and files are the SPDX 2.3 IDs without the `SPDXRef-` prefix, so the elements of both documents can be matched.

<details>
<summary>Result (an excerpt)</summary>

```json
{
  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {
      "@id": "_:creationinfo",
      "created": "2025-02-13T12:22:22Z",
      "createdBy": [
        "http://trivy.dev/container_image/alpine:3.15-6c3e1f0a9b2d4e57#Organization-e95ddbd3c7e9d3fb"
      ],
      "createdUsing": [
        "http://trivy.dev/container_image/alpine:3.15-6c3e1f0a9b2d4e57#Tool-trivy"
      ],
      "specVersion": "3.0.1",
      "type": "CreationInfo"
    },
    {
      "creationInfo": "_:creationinfo",
      "extension": [
        {
          "extension_cdxProperty": [
            {
              "extension_cdxPropName": "aquasecurity:trivy:PkgID",
              "extension_cdxPropValue": "musl@1.2.2-r7",
              "type": "extension_CdxPropertyEntry"
            },
            {
              "extension_cdxPropName": "aquasecurity:trivy:PkgType",
              "extension_cdxPropValue": "alpine",
              "type": "extension_CdxPropertyEntry"
            }
          ],
          "type": "extension_CdxPropertiesExtension"
        }
      ],
      "name": "musl",
      "software_packageUrl": "pkg:apk/alpine/musl@1.2.2-r7?arch=x86_64&distro=3.15.0",
      "software_packageVersion": "1.2.2-r7",
      "software_primaryPurpose": "library",
      "software_sourceInfo": "built package from: musl 1.2.2-r7",
      "spdxId": "http://trivy.dev/container_image/alpine:3.15-6c3e1f0a9b2d4e57#Package-652652be8b6dd1b9",
      "type": "software_Package"
    }
  ]
}
```

</details>

The component type is in `software_primaryPurpose`.
The properties that Trivy adds to the components and that no other SPDX field holds are entries of an `extension_CdxPropertiesExtension` in `extension` of the package, and their names have the `aquasecurity:trivy:` prefix.
Other properties, e.g. from the scanned SBOM, keep their names.
When Trivy reads an SPDX 3.0 document, it reads the properties only from these extensions and ignores `Annotation` elements.
The `@graph` is sorted by `spdxId`, so the output of the same scan is stable.

If you want to include vulnerabilities, you can enable vulnerability scanning via `--scanners vuln`.

```
$ trivy image --scanners vuln --format spdx3-json --output result.spdx3.json alpine:3.15
```

Every detected vulnerability is a `security_Vulnerability` element, and the document declares the `security` profile.
A vulnerability detected in several packages is one element.
The element has the vulnerability ID in `name` and `externalIdentifier` (`cve` for CVE IDs, `securityOther` for others), the title in `summary`, the description, the published and modified times, and the references in `externalRef`: the primary URL is `securityAdvisory`, the other references are `securityOther`.
Every package with vulnerabilities has a `hasAssociatedVulnerability` relationship to them.
The CVSS scores of a vulnerability are `security_CvssV2VulnAssessmentRelationship`, `security_CvssV3VulnAssessmentRelationship` and `security_CvssV4VulnAssessmentRelationship` elements, one per source and CVSS version.
Each of them is a `hasAssessmentFor` relationship from the vulnerability to the packages where it is detected, and the source of the score is an `Organization` in `suppliedBy`.
The `severity` of a CVSS v3 or v4 assessment is the qualitative rating of the score, as SPDX 3.0 defines it, so it can differ from the severity of the source.
CVSS v2 assessments have no severity in SPDX 3.0.
The severities of all the sources are `aquasecurity:trivy:VendorSeverity:<source>` properties in the extension of the vulnerability, and the value is the severity, e.g. `MEDIUM`.
The status of a vulnerability in a package is a VEX assessment from the vulnerability to the package, and the source of the vulnerability data is an `Organization` in `suppliedBy`:

- A vulnerability that the vendor is still investigating is a `security_VexUnderInvestigationVulnAssessmentRelationship` with the `underInvestigationFor` relationship type.
- Any other vulnerability is a `security_VexAffectedVulnAssessmentRelationship` with the `affects` relationship type.
  Its `actionStatement` tells how to fix the vulnerability: `Upgrade <package> to version <fixed version>` when there is a fixed version, otherwise the status of the vulnerability, e.g. `The vendor will not fix this vulnerability`.

The VEX assessments come from matching the package versions against the vulnerability data, not from an analysis of whether the vulnerability is exploitable.

The following limitations apply:

- The severity that Trivy selects for a vulnerability is not written, only the severities of the sources.
- Suppressed vulnerabilities are not written yet.
- The dependencies are written as `dependsOn` relationships without a scope.
  Dev dependencies are not distinguished, and the completeness of the dependencies is not stated.
- If the scanned SBOM has no root component, e.g. an SPDX 2.3 document without a `DESCRIBES` relationship, the `software_Sbom` has no `rootElement`.
  SPDX 3.0.1 requires a `rootElement` in a collection with elements, but Trivy doesn't pick a root that the input doesn't state.
- The vulnerabilities in an SPDX 3.0 document are not read: when Trivy scans the document, it ignores the elements of the Security profile and detects the vulnerabilities in the packages again.

See [SPDX 3.0 input](../target/sbom.md#spdx-30) for the sources that Trivy reads SPDX 3.0 from, including attestations.

### Package Digests
Trivy writes the [package digests](package-digests.md) to CycloneDX `hashes` and SPDX `checksums`. These fields cannot hold the source of a digest, so Trivy writes it to the `aquasecurity:trivy:SourcedDigest` property in CycloneDX and SPDX 3.0 and to the `SourcedDigest` annotation in SPDX 2.3. The value has the `<source>:<algorithm>:<value>` form and refers to the hash with the same value. A hash without such a property has no known source.

```json
"hashes": [
  {
    "alg": "SHA-1",
    "content": "237db0da53131e4548cb1181337fa0f420299e1f"
  }
],
"properties": [
  {
    "name": "aquasecurity:trivy:SourcedDigest",
    "value": "file-content:sha1:237db0da53131e4548cb1181337fa0f420299e1f"
  }
]
```

In SPDX 2.3, if a package was read from its own file, such as a JAR or a metadata file, Trivy puts the digests of the package on the file element that the package contains, for example the `java-archive` and `file-content` digests. The `SourcedDigest` annotations stay on the package. Packages from lock files and binaries, such as `go.mod` or a Go binary, and OS packages have their digests in the package `checksums`. The annotation holds the value in `comment` after the `SourcedDigest: ` prefix.

```json
"checksums": [
  {
    "algorithm": "SHA1",
    "checksumValue": "b1d943abdafd90a5481993600d7ea690f64c6871"
  }
],
"annotations": [
  {
    "annotator": "Tool: trivy-dev",
    "annotationDate": "2026-11-26T07:33:39Z",
    "annotationType": "OTHER",
    "comment": "SourcedDigest: apk-installed-db:sha1:b1d943abdafd90a5481993600d7ea690f64c6871"
  }
]
```

SPDX 3.0 follows the same rules, but the hashes are in `verifiedUsing` of the package or the file element, and the source is the `aquasecurity:trivy:SourcedDigest` property in the extension of the package.

```json
{
  "type": "software_Package",
  "spdxId": "http://trivy.dev/container_image/alpine:3.10-2f8a5d9c1e7b3a64#Package-5d43902b18ed2e2c",
  "verifiedUsing": [
    {
      "type": "Hash",
      "algorithm": "sha1",
      "hashValue": "b1d943abdafd90a5481993600d7ea690f64c6871"
    }
  ],
  "extension": [
    {
      "type": "extension_CdxPropertiesExtension",
      "extension_cdxProperty": [
        {
          "type": "extension_CdxPropertyEntry",
          "extension_cdxPropName": "aquasecurity:trivy:SourcedDigest",
          "extension_cdxPropValue": "apk-installed-db:sha1:b1d943abdafd90a5481993600d7ea690f64c6871"
        }
      ]
    }
  ]
}
```

When Trivy reads an SBOM, it restores the sources from these properties. The restored source is what the SBOM claims, and Trivy does not verify it. A hash without a property gets the `sbom` source.

## Scanning

### SBOM as Target
Trivy can take SBOM documents as input for scanning, e.g `trivy sbom ./sbom.spdx`.
See [here](../target/sbom.md) for more details.

### SBOM Detection inside Targets
Trivy searches for SBOM files in container images with the following extensions:

- `.spdx`
- `.spdx.json`
- `.spdx3.json`
- `.cdx`
- `.cdx.json`

In addition, Trivy automatically detects SBOM files in [Bitnami images](https://github.com/bitnami/containers), [see here](../coverage/others/bitnami.md) for more details.

It is enabled in the following targets.

|     Target      | Enabled |
| :-------------: | :-----: |
| Container Image |    ✓    |
|   Filesystem    |         |
|     Rootfs      |    ✓    |
| Git Repository  |         |
|    VM Image     |    ✓    |
|   Kubernetes    |         |
|       AWS       |         |
|      SBOM       |         |

### SBOM Discovery for Container Images

When scanning container images, Trivy can discover SBOM for those images. [See here](../target/container_image.md) for more details.

[spdx]: https://spdx.github.io/spdx-spec/v2.2.2/
[spdx3]: https://spdx.github.io/spdx-spec/v3.0.1/

[cyclonedx]: https://cyclonedx.org/
[sbom]: https://cyclonedx.org/capabilities/sbom/
[bov]: https://cyclonedx.org/capabilities/bov/
[cbom]: https://cyclonedx.org/capabilities/cbom/

[os_packages]: ../scanner/vulnerability.md#os-packages
[language_packages]: ../scanner/vulnerability.md#language-specific-packages
