## trivy config

Scan config files for misconfigurations

```
trivy config [flags] DIR
```

### Options

```
      --ansible-extra-vars strings                   set additional variables as key=value or @file (YAML/JSON)
      --ansible-inventory strings                    specify inventory host path or a comma-separated host list
      --ansible-playbook strings                     specify playbook file path(s) to scan
      --cache-backend string                         [EXPERIMENTAL] cache backend (e.g. redis://localhost:6379) (default "memory")
      --cache-ttl duration                           cache TTL when using Redis as cache backend
      --cf-params strings                            specify paths to override the CloudFormation parameters files
      --check-namespaces strings                     Rego namespaces
      --checks-bundle-repository string              OCI registry URL to retrieve checks bundle from (default "mirror.gcr.io/aquasec/trivy-checks:2")
      --color string                                 control colored output (only for 'table' format) (allowed values: auto,always,never) (default "auto")
      --compliance string                            compliance report to generate
      --config-check strings                         specify the paths to the Rego check files or to the directories containing them, applying config files
      --config-data strings                          specify paths from which data for the Rego checks will be recursively loaded
      --config-file-schemas strings                  specify paths to JSON configuration file schemas to determine that a file matches some configuration and pass the schema to Rego checks for type checking
      --disable-telemetry[=true|false]               disable sending anonymous usage data to Aqua
      --enable-modules strings                       [EXPERIMENTAL] module names to enable
      --exit-code int                                specify exit code when any security issues are found
      --file-patterns strings                        specify config file patterns
  -f, --format string                                format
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
      --helm-api-versions strings                    Available API versions used for Capabilities.APIVersions. This flag is the same as the api-versions flag of the helm template command. (can specify multiple or separate values with commas: policy/v1/PodDisruptionBudget,apps/v1/Deployment)
      --helm-kube-version string                     Kubernetes version used for Capabilities.KubeVersion. This flag is the same as the kube-version flag of the helm template command.
      --helm-set strings                             specify Helm values on the command line (can specify multiple or separate values with commas: key1=val1,key2=val2)
      --helm-set-file strings                        specify Helm values from respective files specified via the command line (can specify multiple or separate values with commas: key1=path1,key2=path2)
      --helm-set-string strings                      specify Helm string values on the command line (can specify multiple or separate values with commas: key1=val1,key2=val2)
      --helm-values strings                          specify paths to override the Helm values.yaml files
  -h, --help[=true|false]                            help for config
      --ignore-policy string                         specify the Rego file path to evaluate each vulnerability
      --ignorefile string                            specify .trivyignore file (empty string disables loading) (default ".trivyignore")
      --include-deprecated-checks[=true|false]       include deprecated checks
      --include-non-failures[=true|false]            include successes, available with '--scanners misconfig'
      --k8s-version string                           specify k8s version to validate outdated APIs against (example: 1.21.0)
      --misconfig-scanners strings                   comma-separated list of misconfig scanners to use for misconfiguration scanning (default [azure-arm,cloudformation,dockerfile,helm,kubernetes,terraform,terraformplan-json,terraformplan-snapshot,ansible])
      --module-dir string                            specify the directory of the WASM modules to load (default "$HOME/.trivy/modules")
  -o, --output string                                output file name
      --output-plugin-arg string                     [EXPERIMENTAL] output plugin arguments
      --password strings                             password. Comma-separated passwords allowed. TRIVY_PASSWORD should be used for security reasons.
      --password-stdin[=true|false]                  password from stdin. Comma-separated passwords are not supported.
      --raw-config-scanners strings                  specify the types of scanners that will also scan raw configurations. For example, scanners will scan a non-adapted configuration into a shared state (allowed values: terraform)
      --redis-ca string                              Redis CA file location, if using Redis as cache backend
      --redis-cert string                            Redis certificate file location, if using Redis as cache backend
      --redis-key string                             Redis key file location, if using Redis as cache backend
      --redis-tls[=true|false]                       enable Redis TLS with public certificates, if using Redis as cache backend
      --registry-token string                        registry token
      --rego-error-limit int                         maximum number of compile errors allowed during Rego policy evaluation (default 10)
      --render-cause strings                         specify configuration types for which the rendered causes will be shown in the table report (allowed values: terraform,ansible)
      --report string                                specify a compliance report format for the output (allowed values: all,summary) (default "all")
  -s, --severity strings                             severities of security issues to be displayed
                                                     Allowed values:
                                                       - UNKNOWN
                                                       - LOW
                                                       - MEDIUM
                                                       - HIGH
                                                       - CRITICAL
                                                      (default [UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL])
      --skip-check-update[=true|false]               skip fetching rego check updates
      --skip-dirs strings                            specify the directories or glob patterns to skip
      --skip-files strings                           specify the files or glob patterns to skip
      --skip-version-check[=true|false]              suppress notices about version updates and Trivy announcements
      --table-mode strings                           [EXPERIMENTAL] tables that will be displayed in 'table' format (allowed values: summary,detailed) (default [summary,detailed])
  -t, --template string                              output template (file path must have .tpl extension)
      --tf-exclude-downloaded-modules[=true|false]   exclude misconfigurations for downloaded terraform modules
      --tf-vars strings                              specify paths to override the Terraform tfvars files
      --trace-rego[=true|false]                      enable more verbose trace output for custom queries
      --username strings                             username. Comma-separated usernames allowed.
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

