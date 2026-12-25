## trivy module

Manage modules

### Options

```
      --enable-modules strings   [EXPERIMENTAL] module names to enable
  -h, --help[=true|false]        help for module
      --module-dir string        specify the directory of the WASM modules to load (default "$HOME/.trivy/modules")
```

### Options inherited from parent commands

```
      --cacert string                          Path to PEM-encoded CA certificate file
      --cache-dir string                       cache directory (default "/path/to/cache")
  -c, --config string                          config path (empty string disables loading) (default "trivy.yaml")
  -d, --debug[=true|false]                     debug mode
      --generate-default-config[=true|false]   write the default config to trivy-default.yaml
      --insecure[=true|false]                  allow insecure server connections
      --log-format string                      log output format (allowed values: text,json) (default "text")
  -q, --quiet[=true|false]                     suppress progress bar and log output
      --timeout duration                       timeout (default 5m0s)
  -v, --version[=true|false]                   show version
```

### SEE ALSO

* [trivy](trivy.md)	 - Unified security scanner
* [trivy module install](trivy_module_install.md)	 - Install a module
* [trivy module uninstall](trivy_module_uninstall.md)	 - Uninstall a module

