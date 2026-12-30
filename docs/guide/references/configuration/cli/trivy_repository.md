## trivy repository

Scan a repository

```
trivy repository [flags] (REPO_PATH | REPO_URL)
```

### Examples

```
  # Scan your remote git repository
  $ trivy repo https://github.com/knqyf263/trivy-ci-test
  # Scan your local git repository
  $ trivy repo /path/to/your/repository
```

### Options

```
      --ansible-extra-vars strings                   set additional variables as key=value or @file (YAML/JSON)
      --ansible-inventory strings                    specify inventory host path or a comma-separated host list
      --ansible-playbook strings                     specify playbook file path(s) to scan
      --branch string                                pass the branch name to be scanned
      --cache-backend string                         [EXPERIMENTAL] cache backend (e.g. redis://localhost:6379) (default "fs")
      --cache-ttl duration                           cache TTL when using Redis as cache backend
      --cf-params strings                            specify paths to override the CloudFormation parameters files
      --check-namespaces strings                     Rego namespaces
      --checks-bundle-repository string              OCI registry URL to retrieve checks bundle from (default "mirror.gcr.io/aquasec/trivy-checks:2")
      --commit string                                pass the commit hash to be scanned
      --config-check strings                         specify the paths to the Rego check files or to the directories containing them, applying config files
      --config-data strings                          specify paths from which data for the Rego checks will be recursively loaded
      --config-file-schemas strings                  specify paths to JSON configuration file schemas to determine that a file matches some configuration and pass the schema to Rego checks for type checking
      --custom-headers strings                       custom headers in client mode
      --db-repository strings                        OCI repository(ies) to retrieve trivy-db in order of priority (default [mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2])
      --dependency-tree[=true|false]                 [EXPERIMENTAL] show dependency origin tree of vulnerable packages
      --detection-priority string                    specify the detection priority:
                                                       - "precise": Prioritizes precise by minimizing false positives.
                                                       - "comprehensive": Aims to detect more security findings at the cost of potential false positives.
                                                      (allowed values: precise,comprehensive) (default "precise")
      --disable-telemetry[=true|false]               disable sending anonymous usage data to Aqua
      --download-db-only[=true|false]                download/update vulnerability database but don't run a scan
      --download-java-db-only[=true|false]           download/update Java index database but don't run a scan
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
      --git-password string                          password or access token for cloning a remote git repository over HTTPS. TRIVY_GIT_PASSWORD should be used for security reasons.
      --git-username string                          username for cloning a remote git repository over HTTPS
      --helm-api-versions strings                    Available API versions used for Capabilities.APIVersions. This flag is the same as the api-versions flag of the helm template command. (can specify multiple or separate values with commas: policy/v1/PodDisruptionBudget,apps/v1/Deployment)
      --helm-kube-version string                     Kubernetes version used for Capabilities.KubeVersion. This flag is the same as the kube-version flag of the helm template command.
      --helm-set strings                             specify Helm values on the command line (can specify multiple or separate values with commas: key1=val1,key2=val2)
      --helm-set-file strings                        specify Helm values from respective files specified via the command line (can specify multiple or separate values with commas: key1=path1,key2=path2)
      --helm-set-string strings                      specify Helm string values on the command line (can specify multiple or separate values with commas: key1=val1,key2=val2)
      --helm-values strings                          specify paths to override the Helm values.yaml files
  -h, --help[=true|false]                            help for repository
      --ignore-policy string                         specify the Rego file path to evaluate each vulnerability
      --ignore-status strings                        comma-separated list of vulnerability statuses to ignore
                                                     Allowed values:
                                                       - unknown
                                                       - not_affected
                                                       - affected
                                                       - fixed
                                                       - under_investigation
                                                       - will_not_fix
                                                       - fix_deferred
                                                       - end_of_life
      --ignore-unfixed[=true|false]                  display only fixed vulnerabilities
      --ignored-licenses strings                     specify a list of licenses to ignore
      --ignorefile string                            specify .trivyignore file (empty string disables loading) (default ".trivyignore")
      --include-deprecated-checks[=true|false]       include deprecated checks
      --include-dev-deps[=true|false]                include development dependencies in the report (supported: npm, yarn, gradle)
      --include-non-failures[=true|false]            include successes, available with '--scanners misconfig'
      --java-db-repository strings                   OCI repository(ies) to retrieve trivy-java-db in order of priority (default [mirror.gcr.io/aquasec/trivy-java-db:1,ghcr.io/aquasecurity/trivy-java-db:1])
      --license-confidence-level float               specify license classifier's confidence level (default 0.9)
      --license-full[=true|false]                    eagerly look for licenses in source code headers and license files
      --list-all-pkgs[=true|false]                   output all packages in the JSON report regardless of vulnerability (default true)
      --misconfig-scanners strings                   comma-separated list of misconfig scanners to use for misconfiguration scanning (default [azure-arm,cloudformation,dockerfile,helm,kubernetes,terraform,terraformplan-json,terraformplan-snapshot,ansible])
      --module-dir string                            specify the directory of the WASM modules to load (default "$HOME/.trivy/modules")
      --no-progress[=true|false]                     suppress progress bar
      --offline-scan[=true|false]                    do not issue API requests to identify dependencies
  -o, --output string                                output file name
      --output-plugin-arg string                     [EXPERIMENTAL] output plugin arguments
      --parallel int                                 number of goroutines enabled for parallel scanning, set 0 to auto-detect parallelism (default 5)
      --password strings                             password. Comma-separated passwords allowed. TRIVY_PASSWORD should be used for security reasons.
      --password-stdin[=true|false]                  password from stdin. Comma-separated passwords are not supported.
      --pkg-relationships strings                    list of package relationships
                                                     Allowed values:
                                                       - unknown
                                                       - root
                                                       - workspace
                                                       - direct
                                                       - indirect
                                                      (default [unknown,root,workspace,direct,indirect])
      --pkg-types strings                            list of package types (allowed values: os,library) (default [os,library])
      --raw-config-scanners strings                  specify the types of scanners that will also scan raw configurations. For example, scanners will scan a non-adapted configuration into a shared state (allowed values: terraform)
      --redis-ca string                              Redis CA file location, if using Redis as cache backend
      --redis-cert string                            Redis certificate file location, if using Redis as cache backend
      --redis-key string                             Redis key file location, if using Redis as cache backend
      --redis-tls[=true|false]                       enable Redis TLS with public certificates, if using Redis as cache backend
      --registry-token string                        registry token
      --rego-error-limit int                         maximum number of compile errors allowed during Rego policy evaluation (default 10)
      --rekor-url string                             [EXPERIMENTAL] address of rekor STL server (default "https://rekor.sigstore.dev")
      --render-cause strings                         specify configuration types for which the rendered causes will be shown in the table report (allowed values: terraform,ansible)
      --sbom-sources strings                         [EXPERIMENTAL] try to retrieve SBOM from the specified sources (allowed values: oci,rekor)
      --scanners strings                             comma-separated list of what security issues to detect (allowed values: vuln,misconfig,secret,license) (default [vuln,secret])
      --secret-config string                         specify a path to config file for secret scanning (empty string disables loading) (default "trivy-secret.yaml")
      --server string                                server address in client mode
  -s, --severity strings                             severities of security issues to be displayed
                                                     Allowed values:
                                                       - UNKNOWN
                                                       - LOW
                                                       - MEDIUM
                                                       - HIGH
                                                       - CRITICAL
                                                      (default [UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL])
      --show-suppressed[=true|false]                 [EXPERIMENTAL] show suppressed vulnerabilities
      --skip-check-update[=true|false]               skip fetching rego check updates
      --skip-db-update[=true|false]                  skip updating vulnerability database
      --skip-dirs strings                            specify the directories or glob patterns to skip
      --skip-files strings                           specify the files or glob patterns to skip
      --skip-java-db-update[=true|false]             skip updating Java index database
      --skip-version-check[=true|false]              suppress notices about version updates and Trivy announcements
      --skip-vex-repo-update[=true|false]            [EXPERIMENTAL] skip VEX repository update
      --table-mode strings                           [EXPERIMENTAL] tables that will be displayed in 'table' format (allowed values: summary,detailed) (default [summary,detailed])
      --tag string                                   pass the tag name to be scanned
  -t, --template string                              output template (file path must have .tpl extension)
      --tf-exclude-downloaded-modules[=true|false]   exclude misconfigurations for downloaded terraform modules
      --tf-vars strings                              specify paths to override the Terraform tfvars files
      --token string                                 for authentication in client/server mode
      --token-header string                          specify a header name for token in client/server mode (default "Trivy-Token")
      --trace-rego[=true|false]                      enable more verbose trace output for custom queries
      --username strings                             username. Comma-separated usernames allowed.
      --vex strings                                  [EXPERIMENTAL] VEX sources ("repo", "oci" or file path)
      --vuln-severity-source strings                 order of data sources for selecting vulnerability severity level
                                                     Allowed values:
                                                       - nvd
                                                       - redhat
                                                       - redhat-oval
                                                       - debian
                                                       - ubuntu
                                                       - alpine
                                                       - amazon
                                                       - oracle-oval
                                                       - suse-cvrf
                                                       - photon
                                                       - arch-linux
                                                       - alma
                                                       - rocky
                                                       - cbl-mariner
                                                       - azure
                                                       - ruby-advisory-db
                                                       - php-security-advisories
                                                       - nodejs-security-wg
                                                       - ghsa
                                                       - glad
                                                       - aqua
                                                       - osv
                                                       - k8s
                                                       - wolfi
                                                       - chainguard
                                                       - bitnami
                                                       - govulndb
                                                       - julia
                                                       - bottlerocket
                                                       - echo
                                                       - echo-osv
                                                       - minimos
                                                       - rootio
                                                       - rapidfort
                                                       - auto
                                                      (default [auto])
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

