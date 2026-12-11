# Java
Trivy supports five types of Java scanning: `JAR/WAR/PAR/EAR`, `pom.xml`, `*gradle.lockfile`, `*.sbt.lock`, and `<JAVA_HOME>/release` files.

Each artifact supports the following scanners:

| Artifact             | SBOM | Vulnerability | License |
|----------------------|:----:|:-------------:|:-------:|
| JAR/WAR/PAR/EAR      |  ✓   |       ✓       |    ✓[^9]    |
| pom.xml              |  ✓   |       ✓       |    ✓    |
| *gradle.lockfile     |  ✓   |       ✓       |    ✓    |
| *.sbt.lock           |  ✓   |       ✓       |    -    |
| `<JAVA_HOME>/release` |  ✓   |       ✓       |    -    |

The following table provides an outline of the features Trivy offers.

| Artifact         |    Internet access    |    Dev dependencies    | [Dependency graph][dependency-graph] | Position | [Detection Priority][detection-priority] |
|------------------|:---------------------:|:----------------------:|:------------------------------------:|:--------:|:----------------------------------------:|
| JAR/WAR/PAR/EAR  |     Trivy Java DB     |        Include         |                  -                   |    -     |                Not needed                |
| pom.xml          | Maven repository [^1] |        Exclude         |                  ✓                   |  ✓[^7]   |                    -                     |
| *gradle.lockfile |           -           | [Exclude](#gradlelock) |                  ✓                   |    ✓     |                Not needed                |
| *.sbt.lock       |           -           |        Exclude         |                  -                   |    ✓     |                Not needed                |

These may be enabled or disabled depending on the target.
See [here](./index.md) for the detail.

## JAR/WAR/PAR/EAR
To find information about your JAR[^2] file, Trivy parses `pom.properties` and `MANIFEST.MF` files in your JAR[^2] file and takes required properties[^3].
Only the main section of `MANIFEST.MF` is used for artifact properties, because the individual sections that may follow it describe packages or files inside the archive rather than the archive itself.

If those files don't exist or don't contain enough information - Trivy will try to find this JAR[^2] file in [trivy-java-db](https://github.com/aquasecurity/trivy-java-db).
The Java DB will be automatically downloaded/updated when any JAR[^2] file is found.
It is stored in [the cache directory](../../configuration/cache.md#cache-directory).

!!! warning "EXPERIMENTAL"
    Finding JARs in `trivy-java-db` is an experimental function.

Base JAR[^2] may contain inner JARs[^2] within itself.
To find information about these JARs[^2], the same logic is used as for the base JAR[^2].

`table` format only contains the name of root JAR[^2] . To get the full path to inner JARs[^2] use the `json` format.

### Licenses
Trivy detects licenses for a JAR[^2] from four sources, in this order:

1. **Embedded POM** — the `<licenses>` block of the embedded `META-INF/maven/<groupId>/<artifactId>/pom.xml`, matched to the package by `groupId:artifactId`. A `<license>` is taken from its `<name>`; when the `<name>` is empty, the `<url>` is used instead if it maps to a known SPDX license.
2. **Jenkins plugin manifest** — `Plugin-License-Name` attributes in `META-INF/MANIFEST.MF`, including suffixed variants such as `Plugin-License-Name-2`.
3. **OSGi `Bundle-License` manifest header** — the `Bundle-License` header of `META-INF/MANIFEST.MF`. Each entry is used when it is an SPDX license ID, or a URL (including the entry's `link` attribute) that maps to a known SPDX license.
4. **License files** — `LICENSE`, `LICENCE` or `COPYRIGHT` files (including variants like `LICENSE.txt`) located at the JAR[^2] root or directly under `META-INF/`. Their content is classified with the [license classifier](../../scanner/license.md). A license file carries no `groupId:artifactId`, so it is attached only when the JAR[^2] contains a single artifact; in uber/shaded JARs[^2] (multiple artifacts) the owner is ambiguous and such files are skipped.

Notes and limitations:

- License URLs are mapped to SPDX IDs using the `seeAlso` references of the [SPDX license list](https://spdx.org/licenses/licenses.json); a URL that does not map to a known SPDX license is skipped, so the next source is tried.
- Coverage is limited: many JARs[^2] declare a license only in a parent POM (which is not expanded in the embedded `pom.xml`) or ship no Maven descriptor at all.
- A single license file may bundle the texts of third-party components (e.g. Spring or Tomcat artifacts), so a package can be reported with several licenses found in that file, not only its own.

## pom.xml
Trivy parses your `pom.xml` file and tries to find files with dependencies from these local locations.

- project directory[^4]
- relativePath field[^5]
- local repository directory[^6].

### remote repositories
If your machine doesn't have the necessary files - Trivy tries to find the information about these dependencies in the remote repositories:

- [repositories from pom files][maven-pom-repos]
- [maven central repository][maven-central]

Trivy reproduces Maven's repository selection and priority:

- for snapshot artifacts:
    - check only snapshot repositories from pom files (if exists)
- for other artifacts:
    - check release repositories from pom files (if exists)
    - check [maven central][maven-central]

!!! Note
    Trivy only takes information about packages. We don't take a list of vulnerabilities for packages from the `maven repository`.
    Information about data sources for Java you can see [here](../../scanner/vulnerability.md#langpkg-data-sources).

You can disable connecting to the maven repository with the `--offline-scan` flag.
The `--offline-scan` flag does not affect the Trivy database.
The vulnerability database will be downloaded anyway.

!!! Warning
    Trivy may skip some dependencies (that were not found on your local machine) when the `--offline-scan` flag is passed.

### mirrors
Trivy supports several ways to set up mirrors for Maven repositories:

- `<mirrors>` in your Maven [`settings.xml`][maven-mirror-settings] — both the global and the user file.
- The Trivy [config file][config-file] — see [config-file mirrors](#config-file-mirrors) below.

#### resolving priority
For each package that needs to be fetched from a remote repository, Trivy applies the following order:

1. mirror from `settings.xml`;
2. mirrors[^10] from the config file.

!!! note
    Trivy supports chained resolution across the two sources: if `settings.xml` maps `repo1 -> repo2` and the config file maps `repo2 -> repo3`, then `repo1` resolves to `repo3`.

#### config-file mirrors
`scan.maven.mirrors` is a list of entries, each mapping a `source` repository URL to the ordered `targets` that mirror it, tried in turn. Use it to avoid modifying `settings.xml` (for example in CI) and to configure several fallback mirrors[^10] for a single repository:

```yaml
scan:
  maven:
    mirrors:
      - source: https://repo.maven.apache.org/maven2/
        targets:
          - https://my-internal-mirror/maven2/
          - https://backup-mirror/maven2/
```

To mirror Maven Central, use `https://repo.maven.apache.org/maven2/` as the `source`.
As in Maven, a mirrored repository is never queried directly, so a dependency is reported as not found when every mirror of it fails.

!!! warning "Credentials"
    Config-file mirrors do not read credentials from `settings.xml` `<server>` entries. To authenticate, embed them in the mirror URL (`https://user:password@host/...`), which stores the password in plaintext in the config file. For a secure setup, configure the mirror in `settings.xml` instead.

### supported scopes
Trivy only scans `import`, `compile`, `runtime` and empty [maven scopes][maven-scopes]. Other scopes and `Optional` dependencies are not currently being analyzed.

### empty dependency version
There are cases when Trivy cannot determine the version of dependencies:

- Unable to determine the version from the parent because the parent is not reachable;
- The dependency uses a [hard requirement][version-requirement] with more than one version.

In these cases, Trivy uses an empty version for the dependency.

!!! Warning
    Trivy doesn't detect child dependencies for dependencies without a version.

### maven-invoker-plugin
Typically, the integration tests directory (`**/[src|target]/it/*/pom.xml`) of [maven-invoker-plugin][maven-invoker-plugin] doesn't contain actual `pom.xml` files and should be skipped to avoid noise.

Trivy marks dependencies from these files as the development dependencies and skip them by default.
If you need to show them, use the `--include-dev-deps` flag.


## Gradle.lock
`gradle.lock` files only contain information about used dependencies.

!!!note
    All necessary files are checked locally. Gradle file scanning doesn't require internet access.

By default, Trivy doesn't report development dependencies. 
Use the `--include-dev-deps` flag to include them in the results.

### Dependency-tree
!!! warning "EXPERIMENTAL"
    This feature might change without preserving backwards compatibility.
Trivy finds child dependencies from `*.pom` files in the cache[^8] directory.

But there is no reliable way to determine direct dependencies (even using other files).
Therefore, we mark all dependencies as indirect to use logic to guess direct dependencies and build a dependency tree.

### Licenses
Trivy also can detect licenses for dependencies.

Make sure that you have cache[^8] directory to find licenses from `*.pom` dependency files.


## SBT

`build.sbt.lock` files only contain information about used dependencies. This requires a lockfile generated using the
[sbt-dependency-lock][sbt-dependency-lock] plugin.

!!!note
    All necessary files are checked locally. SBT file scanning doesn't require internet access.

## Java runtime

Trivy detects unpackaged OpenJDK-based Java runtimes (such as Eclipse Temurin, Amazon Corretto, Azul Zulu, Liberica, and `jlink` custom runtime images) by parsing `<JAVA_HOME>/release` metadata files (`JAVA_VERSION`, `JAVA_RUNTIME_VERSION`, `IMPLEMENTOR`, `IMPLEMENTOR_VERSION`, and `MODULES`).

Detected runtimes are reported with type `jdk`, normalized to JEP 322 version format (for example, `17.0.13+11`), and assigned a `pkg:generic/openjdk@<version>` PURL in SBOM reports. Vulnerability matching queries the `openjdk` advisory ecosystem in `trivy-db`, with exact vendor build/revision matching against AWS ALAS `java-*-amazon-corretto` advisories when `IMPLEMENTOR_VERSION` identifies Amazon Corretto. When `MODULES` is present (such as in `jlink` images), vulnerabilities scoped unambiguously to omitted non-base JPMS modules (for example, `java.desktop`) are excluded.

[^1]: Uses maven repository to get information about dependencies. Internet access required.
[^2]: It means `*.jar`, `*.war`, `*.par` and `*.ear` file
[^3]: `ArtifactID`, `GroupID` and `Version`
[^4]: e.g. when parent pom.xml file has `../pom.xml` path
[^5]: When you use dependency path in `relativePath` field in pom.xml file
[^6]: `/Users/<username>/.m2/repository` (for Linux and Mac) and `C:/Users/<username>/.m2/repository` (for Windows) by default
[^7]: To avoid confusion, Trivy only finds locations for direct dependencies from the base pom.xml file.
[^8]: The supported directories are `$GRADLE_USER_HOME/caches` and `$HOME/.gradle/caches` (`%HOMEPATH%\.gradle\caches` for Windows).
[^9]: License detection is limited. See [Licenses](#licenses) for details.
[^10]: The mirrors are tried in order, falling back to the next one when the requested POM is not found.

[dependency-graph]: ../../configuration/reporting.md#show-origins-of-vulnerable-dependencies
[maven-invoker-plugin]: https://maven.apache.org/plugins/maven-invoker-plugin/usage.html
[maven-central]: https://repo.maven.apache.org/maven2/
[maven-pom-repos]: https://maven.apache.org/settings.html#repositories
[maven-mirror-settings]: https://maven.apache.org/guides/mini/guide-mirror-settings.html
[config-file]: ../../references/configuration/config-file.md
[maven-scopes]: https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html#Dependency_Scope
[sbt-dependency-lock]: https://stringbean.github.io/sbt-dependency-lock
[detection-priority]: ../../scanner/vulnerability.md#detection-priority
[version-requirement]: https://maven.apache.org/pom.html#dependency-version-requirement-specification
