# Terraform
Trivy supports the scanners listed in the table below.

|     Scanner      | Supported |
|:----------------:|:---------:|
| Misconfiguration |     ✓     |
|      Secret      |     ✓     |

It supports the following formats:

|     Format    | Supported |
|:-------------:|:---------:|
|     JSON      |     ✓     |
|      HCL      |     ✓     |
| Plan Snapshot |     ✓     |
|   Plan JSON   |     ✓     |

Trivy can scan Terraform Plan files (snapshots) or their JSON representations. To create a Terraform Plan and scan it, run the following command:
```bash
terraform plan --out tfplan
trivy config tfplan
```

To scan a Terraform Plan representation in JSON format, run the following command:
```bash
terraform show -json tfplan > tfplan.json
trivy config tfplan.json
```

## Misconfiguration
Trivy recursively searches directories and scans all found Terraform files.
It also evaluates variables, imports, and other elements within Terraform files to detect misconfigurations.

### Value Overrides
You can provide `tf-vars` files to Trivy to override default values specified in the Terraform HCL code.

```bash
trivy config --tf-vars dev.terraform.tfvars ./infrastructure/tf
```

### Templates
By default, Trivy supports `templatefile()` only for templates with the `.tftpl` extension. For templates with other extensions, add a [file pattern](../../configuration/skipping.md#customizing-file-handling):

```bash
trivy config --file-patterns 'terraform:\.tpl$' ./infrastructure/tf
```

### Remote modules

When scanning Terraform configurations for misconfigurations, Trivy downloads the modules whose source is remote. Downloads are enabled by default and cannot be turned off from the CLI.

Scanning an untrusted configuration can therefore cause network requests to hosts chosen by its author, including services reachable from the scanning environment. When scanning untrusted configurations, allow outbound traffic only to the module registries and repositories you trust, and block access to sensitive internal services, such as cloud instance metadata endpoints.

To avoid downloading modules during the scan, run `terraform init` first in an environment you control and include the resulting `.terraform/modules` directory with the configuration. Trivy reuses modules from that cache, but may still attempt downloads if a required module cannot be loaded.

#### Exclude Downloaded Terraform Modules

By default, downloaded modules are also scanned.
If you don't want their findings in the report, you can use the `--tf-exclude-downloaded-modules` flag. The modules are still downloaded and evaluated, but the findings from them are marked as ignored.

```bash
trivy config --tf-exclude-downloaded-modules ./configs
```

### OpenTofu
Trivy scans OpenTofu files with the `.tofu` and `.tofu.json` extensions the same way it scans Terraform files.

OpenTofu gives a `.tofu` file precedence over a `.tf` file with the same name, so Trivy does the same and skips the shadowed file. The pairing is per extension, which means `main.tofu` shadows `main.tf`, and `main.tofu.json` shadows `main.tf.json`. A `.tf` file without an OpenTofu counterpart is always scanned.

If you keep both variants in a repository and want to scan it as Terraform, skip the OpenTofu files. Note that `.tofu` and `.tofu.json` need separate patterns:

```bash
trivy config --skip-files "**/*.tofu" --skip-files "**/*.tofu.json" ./configs
```

## Secret
The secret scan is performed on plain text files, with no special treatment for Terraform.

## Limitations

### Terraform configurations

#### Filesystem functions

Trivy treats the scan root as a trust boundary: only files within it are considered trusted input.
Functions such as `file()`, `filebase64()`, `templatefile()`, and related file-reading functions cannot access paths outside the scanned directory.

```hcl
# Works: path is within the scan root
user_data = file("scripts/bootstrap.sh")

# Fails: path escapes the scan root
user_data = file("../shared/bootstrap.sh")
```

This can affect configurations that reference shared files from a parent directory, for example, when scanning a subdirectory such as `envs/production/`, while shared files live at the repository root.

**Workaround:** scan from the repository root so all referenced files fall within the scan boundary:

```bash
trivy config --skip-dirs envs/staging ./
```

If certain checks produce false positives due to unresolved `file()` calls, they can be suppressed using `--ignore-policy` or inline `# trivy:ignore` comments.

#### Data sources and computed attributes

Trivy relies on static analysis of Terraform configurations. As a result, data sources and
resource attributes whose values are only known after creation or update are not fully supported.

Terraform evaluates `data` blocks by querying the provider during the `plan` phase. However,
Trivy does not execute provider calls and therefore cannot resolve values that depend on
external or cloud state. Such values are treated as `unknown` during static analysis.

The same limitation applies to resource attributes marked as computed, whose values become
available only after a resource is created or updated (for example, autogenerated IDs, IP addresses,
or DNS names).

Because of this, expressions that depend on `data` blocks or computed attributes may:

- be evaluated as `unknown`, or
- fall back to default values (for example, when using the `try` function),

which can lead to false positives or false negatives during misconfiguration detection.

### Terraform Plan JSON

#### for_each and count in expressions

The plan created by Terraform does not provide complete information about references in expressions 
that use `each` or `count` objects. For this reason, in some situations it is not possible 
to establish references between resources that are needed for checks when detecting misconfigurations.
An example of such a configuration is:

```hcl
locals {
  buckets = toset(["test"])
}

resource "aws_s3_bucket" "this" {
  for_each = local.buckets
  bucket   = each.key
}

resource "aws_s3_bucket_acl" "this" {
  for_each = local.buckets
  bucket   = aws_s3_bucket.this[each.key].id
  acl      = "private"
}
```

With this configuration, the plan will not contain information about which attribute 
of the `aws_s3_bucket` resource is referenced by the `aws_s3_bucket_acl` resource.

See more [here](https://github.com/hashicorp/terraform/issues/30826).