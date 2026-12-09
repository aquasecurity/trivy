# Azure Linux (CBL-Mariner)

*CBL-Mariner was rebranded to Azure Linux for version 3.0 onwards.*

Trivy supports the following scanners for OS packages.

| Version          | SBOM  | Vulnerability | License |
| ---------------- | :---: | :-----------: | :-----: |
| 1.0              |   ✔   |       ✔       |    ✔    |
| 1.0 (Distroless) |   ✔   |       ✔       |         |
| 2.0              |   ✔   |       ✔       |    ✔    |
| 2.0 (Distroless) |   ✔   |       ✔       |         |
| 3.0              |   ✔   |       ✔       |    ✔    |
| 3.0 (Distroless) |   ✔   |       ✔       |         |
| 4.0              |   ✔   |       ✔       |    ✔    |


The following table provides an outline of the targets Trivy supports.

| Version | Container image | Virtual machine |     Arch     |
| ------- | :-------------: | :-------------: | :----------: |
| 1.0     |        ✔        |        ✔        | amd64, arm64 |
| 2.0     |        ✔        |        ✔        | amd64, arm64 |
| 3.0     |        ✔        |        ✔        | amd64, arm64 |
| 4.0     |        ✔        |                 | amd64, arm64 |

The table below outlines the features offered by Trivy.

|               Feature                | Supported |
|:------------------------------------:|:---------:|
|    Detect unfixed vulnerabilities    |     ✓     |
| [Dependency graph][dependency-graph] |     ✓     |
|        End of life awareness         |     -     |

## SBOM
Trivy detects packages that have been installed through package managers such as `tdnf`, `dnf` and `yum`.

## Vulnerability
Azure Linux offers its own security advisories, and these are utilized when scanning Azure Linux for vulnerabilities.

### Data Source
See [here](../../scanner/vulnerability.md#data-sources).

For 4.0, Trivy uses the [MSRC CSAF VEX][csaf-vex] feed. For 3.0 and older versions, Trivy uses [Azure Linux OVAL][oval].

### Fixed Version
For 4.0, Trivy takes the fixed version from the `vendor_fix` remediation of the [CSAF VEX][csaf-vex] document. Microsoft names the same version as the fixed package version in its [guide to Azure Linux CVEs][azl-cve]. The `fixed` product of the document can be an older build that still has the vulnerability, so Trivy uses it only when the document has no `vendor_fix` remediation.

For 3.0 and older versions, Trivy takes fixed versions from [Azure Linux OVAL][oval].

### Severity
For 4.0, Trivy takes the severity from the CVSS v3 score that the [CSAF VEX][csaf-vex] document gives for Azure Linux 4.0 packages. If the document has no such score, Trivy takes the severity from NVD and then from other vendors, as described in [Severity Selection][severity-selection].

For 3.0 and older versions, Trivy calculates the severity of an issue based on the severity provided in [Azure Linux OVAL][oval].

### Status
Trivy supports the following [vulnerability statuses] for Azure Linux.

|       Status        | Supported |
| :-----------------: | :-------: |
|        Fixed        |     ✓     |
|      Affected       |     ✓     |
| Under Investigation |     ✓     |
|    Will Not Fix     |           |
|    Fix Deferred     |           |
|     End of Life     |           |

Under Investigation is supported only for 4.0. When the CSAF VEX document lists a package only as `under_investigation`, Trivy reports the vulnerability with this status. To hide such vulnerabilities, use `--ignore-status under_investigation`.


## License
Trivy identifies licenses by examining the metadata of RPM packages.

!!! note
    License detection is not supported for Azure Linux Distroless images.


[dependency-graph]: ../../configuration/reporting.md#show-origins-of-vulnerable-dependencies

[oval]: https://github.com/microsoft/AzureLinuxVulnerabilityData/
[csaf-vex]: https://msrc.microsoft.com/csaf/vex/
[azl-cve]: https://learn.microsoft.com/en-us/azure/azure-linux/manage-common-vulnerabilities-exposures
[severity-selection]: ../../scanner/vulnerability.md#severity-selection

[vulnerability statuses]: ../../configuration/filtering.md#by-status
