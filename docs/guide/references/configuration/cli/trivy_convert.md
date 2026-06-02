## trivy convert

Convert Trivy JSON report into a different format

```
trivy convert [flags] RESULT_JSON
```

### Examples

```
  # report conversion
  $ trivy image --format json --output result.json debian:11
  $ trivy convert --format cyclonedx --output result.cdx result.json

```

### Options

```
      --color string                   control colored output (only for 'table' format) (allowed values: auto,always,never) (default "auto")
      --compliance string              compliance report to generate
      --dependency-tree[=true|false]   [EXPERIMENTAL] show dependency origin tree of vulnerable packages
      --exit-code int                  specify exit code when any security issues are found
      --exit-on-eol int                exit with the specified code when the OS reaches end of service/life
  -f, --format string                  format
                                       Allowed values:
                                         - table
                                         - json
                                         - template
                                         - sarif
                                         - cyclonedx
                                         - spdx
                                         - spdx-json
                                         - spdx3-json
                                         - github
                                         - cosign-vuln
                                        (default "table")
  -h, --help[=true|false]              help for convert
      --ignore-policy string           specify the Rego file path to evaluate each vulnerability
      --ignorefile string              specify .trivyignore file (empty string disables loading) (default ".trivyignore")
      --list-all-pkgs[=true|false]     output all packages in the JSON report regardless of vulnerability (default true)
  -o, --output string                  output file name
      --output-plugin-arg string       [EXPERIMENTAL] output plugin arguments
      --report string                  specify a report format for the output (allowed values: all,summary) (default "all")
      --scanners strings               List of scanners included when generating the json report. Used only for rendering the summary table.
                                       Allowed values:
                                         - vuln
                                         - misconfig
                                         - secret
                                         - license
                                         - crypto
  -s, --severity strings               severities of security issues to be displayed
                                       Allowed values:
                                         - UNKNOWN
                                         - LOW
                                         - MEDIUM
                                         - HIGH
                                         - CRITICAL
                                        (default [UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL])
      --show-suppressed[=true|false]   [EXPERIMENTAL] show suppressed vulnerabilities
      --table-mode strings             [EXPERIMENTAL] tables that will be displayed in 'table' format (allowed values: summary,detailed) (default [summary,detailed])
  -t, --template string                output template (file path must have .tpl extension)
```

### Options inherited from parent commands

```
      --cacert string                          Path to PEM-encoded CA certificate file
      --cache-dir string                       cache directory (default "/path/to/cache")
  -c, --config string                          config path (empty string disables loading) (default "trivy.yaml")
  -d, --debug[=true|false]                     debug mode
      --generate-default-config[=true|false]   write the default config to trivy-default.yaml
      --insecure[=true|false]                  allow insecure server connections
  -q, --quiet[=true|false]                     suppress progress bar and log output
      --timeout duration                       timeout (default 5m0s)
  -v, --version[=true|false]                   show version
```

### SEE ALSO

* [trivy](trivy.md)	 - Unified security scanner

