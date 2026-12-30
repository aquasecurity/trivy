# Security Policy

## Supported Versions

This is an open source project that is provided as-is without warranty or liability.
As such, there is no supportability commitment. The maintainers will do the best they can to address any report promptly and responsibly.

## Reporting a Vulnerability

Before submitting a report, please review the [project scope and principles](https://trivy.dev/docs/latest/community/principles/#intentional-attacks) and the relevant security considerations:

- [Configuration files](https://trivy.dev/docs/latest/guide/configuration/#security-considerations)
- [Report templates](https://trivy.dev/docs/latest/guide/configuration/reporting/#custom-template)
- [Client/server deployments](https://trivy.dev/docs/latest/guide/references/modes/client-server/#security-considerations)
- [Plugins](https://trivy.dev/docs/latest/guide/plugin/#security-considerations) and [modules](https://trivy.dev/docs/latest/guide/advanced/modules/#overview)
- [Terraform remote modules](https://trivy.dev/docs/latest/guide/coverage/iac/terraform/#remote-modules) and [filesystem functions](https://trivy.dev/docs/latest/guide/coverage/iac/terraform/#filesystem-functions)
- [Registry credentials](https://trivy.dev/docs/latest/guide/advanced/private-registries/#passing-credentials) and [Maven mirror credentials](https://trivy.dev/docs/latest/guide/coverage/language/java/#config-file-mirrors)
- [VEX attestations](https://trivy.dev/docs/latest/guide/supply-chain/vex/oci/#step-3-use-vex-attestation-with-trivy)
- [HTTP request/response tracing](https://trivy.dev/docs/latest/guide/references/troubleshooting/#http-requestresponse-tracing)

Please use the "Private vulnerability reporting" feature under the "Security" tab to report vulnerabilities in **Trivy itself**. If you are unsure whether an issue is in scope, please report it privately.

## Out of Scope

Please use [GitHub Discussions](https://github.com/aquasecurity/trivy/discussions) for the following issues. Previously published advisories do not override this policy.

- **Dependency vulnerabilities.** This includes all vulnerabilities in third-party modules used by Trivy.
- **False positives and false negatives.** Trivy reports a finding incorrectly or misses an issue in a scan target.
- **Detection evasion.** Someone deliberately alters package metadata or an SBOM to hide a vulnerable component.
- **Hardening suggestions.** A proposed safeguard would improve security, but the report identifies no concrete security impact.
- **Configuration and report templates.** Settings and templates behave as documented. This includes settings Trivy automatically loads from the current working directory, even in an untrusted checkout.
- **Plugin permissions.** A plugin the user explicitly installs and runs can access files and network services with that user's permissions.
- **Existing attacker capabilities.** The attacker can already achieve the same effect on the same resources without Trivy or any additional access.
- **Expected resource use.** CPU time, memory, or disk usage is proportionate to the size and complexity of the scan target.
- **Availability loss confined to the caller's own job.** This includes a panic, hang, or out-of-memory error that stops only the current scan or CI job. Please report serious risks to other jobs, users, or services privately for case-by-case review, such as a shared server crash or disproportionate memory use that could disrupt unrelated workloads in a realistic deployment.
