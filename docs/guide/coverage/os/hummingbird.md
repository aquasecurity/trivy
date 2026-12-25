# Hummingbird OS
Hummingbird OS is the distribution used by [Red Hat Hardened Images][hardened-images].

Trivy supports the following scanners for OS packages.

|    Scanner    | Supported |
|:-------------:|:---------:|
|     SBOM      |     ✓     |
| Vulnerability |     -     |
|    License    |     ✓     |

Please see [here](index.md#supported-os) for supported versions.

## SBOM
Trivy detects packages that are listed in the RPM database.

### Package URL
Package URLs of these packages use the `redhat` namespace, as Red Hat does for its packages, and the `distro` qualifier keeps the distribution name, e.g. `pkg:rpm/redhat/audit-libs@4.2.2-2.hum1?arch=x86_64&distro=hummingbird-20251124`.

## License
Trivy identifies licenses by examining the metadata of RPM packages.

[hardened-images]: https://www.redhat.com/en/products/hardened-images
