package cargo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"

	"github.com/BurntSushi/toml"
	"github.com/mitchellh/hashstructure/v2"
	"github.com/samber/lo"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/go-version/pkg/semver"
	goversion "github.com/aquasecurity/go-version/pkg/version"
	"github.com/aquasecurity/trivy/pkg/dependency"
	"github.com/aquasecurity/trivy/pkg/dependency/parser/rust/cargo"
	"github.com/aquasecurity/trivy/pkg/detector/library/compare"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/aquasecurity/trivy/pkg/fanal/analyzer/language"
	"github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/utils/fsutils"
)

func init() {
	analyzer.RegisterPostAnalyzer(analyzer.TypeCargo, newCargoAnalyzer)
}

const version = 3

var requiredFiles = []string{
	types.CargoLock,
	types.CargoToml,
}

type cargoAnalyzer struct {
	logger     *log.Logger
	lockParser language.Parser
	comparer   compare.GenericComparer
}

func newCargoAnalyzer(_ analyzer.AnalyzerOptions) (analyzer.PostAnalyzer, error) {
	return &cargoAnalyzer{
		logger:     log.WithPrefix("cargo"),
		lockParser: cargo.NewParser(),
		comparer:   compare.GenericComparer{},
	}, nil
}

func (a cargoAnalyzer) PostAnalyze(ctx context.Context, input analyzer.PostAnalysisInput) (*analyzer.AnalysisResult, error) {
	var apps []types.Application

	required := func(path string, _ fs.DirEntry) bool {
		return filepath.Base(path) == types.CargoLock || input.FilePatterns.Match(path)
	}

	err := fsutils.WalkDir(input.FS, ".", required, func(filePath string, _ fs.DirEntry, r io.Reader) error {
		// Parse Cargo.lock
		app, err := a.parseCargoLock(ctx, filePath, r)
		if err != nil {
			return xerrors.Errorf("parse error: %w", err)
		} else if app == nil {
			return nil
		}

		// Parse Cargo.toml alongside Cargo.lock to identify the direct dependencies
		if err = a.removeDevDependencies(input.FS, path.Dir(filePath), app); err != nil {
			a.logger.Warn("Unable to parse Cargo.toml to identify direct dependencies",
				log.FilePath(path.Join(path.Dir(filePath), types.CargoToml)), log.Err(err))
		}
		sort.Sort(app.Packages)
		apps = append(apps, *app)

		return nil
	})
	if err != nil {
		return nil, xerrors.Errorf("cargo walk error: %w", err)
	}

	return &analyzer.AnalysisResult{
		Applications: apps,
	}, nil
}

func (a cargoAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	fileName := filepath.Base(filePath)
	return slices.Contains(requiredFiles, fileName)
}

func (a cargoAnalyzer) Type() analyzer.Type {
	return analyzer.TypeCargo
}

func (a cargoAnalyzer) Version() int {
	return version
}

func (a cargoAnalyzer) parseCargoLock(ctx context.Context, filePath string, r io.Reader) (*types.Application, error) {
	return language.Parse(ctx, types.Cargo, filePath, r, a.lockParser)
}

func (a cargoAnalyzer) removeDevDependencies(fsys fs.FS, dir string, app *types.Application) error {
	cargoTOMLPath := path.Join(dir, types.CargoToml)
	root, workspaces, directDeps, err := a.parseRootCargoTOML(fsys, cargoTOMLPath)
	if errors.Is(err, fs.ErrNotExist) {
		a.logger.Debug("Cargo.toml not found", log.FilePath(cargoTOMLPath))
		return nil
	} else if err != nil {
		return xerrors.Errorf("unable to parse %s: %w", cargoTOMLPath, err)
	}

	// Cargo.toml file can contain same packages with different versions.
	// Save versions separately for version comparison by comparator
	pkgIDs := lo.SliceToMap(app.Packages, func(pkg types.Package) (string, types.Package) {
		return pkg.ID, pkg
	})

	// Identify direct dependencies.
	// Declarations stay per table and per member, so the same crate can be
	// required at more than one version. Each declaration still selects one
	// resolved package.
	pkgs := make(map[string]types.Package)
	for _, dep := range directDeps {
		versionless := versionlessLockDeps(dep, root, workspaces, pkgIDs)
		for _, pkg := range app.Packages {
			if !a.matchesDirectDependency(pkg, dep, root, workspaces, versionless) {
				continue
			}

			// Mark as a direct dependency
			pkg.Indirect = false
			pkg.Relationship = types.RelationshipDirect
			pkgs[pkg.ID] = pkg
			break
		}
	}

	// Walk indirect dependencies
	// Since it starts from direct dependencies, devDependencies will not appear in this walk.
	for _, pkg := range pkgs {
		a.walkIndirectDependencies(pkg, pkgIDs, pkgs)
	}

	// Identify root and workspace packages
	for pkgID, pkg := range pkgIDs {
		switch {
		case pkgID == root:
			pkg.Relationship = types.RelationshipRoot
		case slices.Contains(workspaces, pkgID):
			pkg.Relationship = types.RelationshipWorkspace
		default:
			continue
		}

		// Root/workspace package may include dev dependencies in lock file, so we need to remove them.
		pkg.DependsOn = lo.Filter(pkg.DependsOn, func(dep string, _ int) bool {
			_, ok := pkgs[dep]
			return ok || slices.Contains(workspaces, dep)
		})
		pkgs[pkgID] = pkg
	}

	// Cargo allows creating cargo.toml files without name and version.
	// In this case, the lock file will not include this package.
	// e.g. when root cargo.toml contains only workspaces.
	// So we have to add it ourselves, and the ID in this case will be the hash of the toml file.
	if _, ok := pkgs[root]; !ok {
		pkgs[root] = types.Package{
			ID:           root,
			Relationship: types.RelationshipRoot,
			DependsOn:    workspaces,
		}
	}

	pkgSlice := lo.Values(pkgs)
	sort.Sort(types.Packages(pkgSlice))

	// Save only prod packages
	app.Packages = pkgSlice
	return nil
}

type cargoToml struct {
	Package      Package                            `toml:"package"`
	Dependencies Dependencies                       `toml:"dependencies"`
	Target       map[string]map[string]Dependencies `toml:"target"`
	Workspace    cargoTomlWorkspace                 `toml:"workspace"`
}

type Package struct {
	Name    string `toml:"name"`
	Version any    `toml:"version"`
}

type cargoTomlWorkspace struct {
	Dependencies Dependencies `toml:"dependencies"`
	Members      []string     `toml:"members"`
	Package      struct {
		Version string `toml:"version"`
	} `toml:"package"`
}

type Dependencies map[string]any

// cargoDependency is one dependency declaration from a Cargo.toml table.
// The same crate may be declared more than once: by different workspace
// members, or in [dependencies] and [target.*.dependencies] of one package.
type cargoDependency struct {
	Name       string
	Constraint string
	// declarer is the package ID of the manifest this declaration comes from.
	// An inherited workspace dependency is attributed to the package that
	// writes `workspace = true`. A [workspace.dependencies] entry that nobody
	// inherits is attributed to the workspace root.
	declarer string
	// fromWorkspace is set only for [workspace.dependencies] entries that no
	// package inherits. Those stay direct dependencies of the workspace, and a
	// versionless one is matched against the root and every member.
	// A git/path dependency written on a package is matched only against that
	// package, so another member's version of the same crate is not selected.
	fromWorkspace bool
}

// parsedManifest is one Cargo.toml. Dependency tables are kept separate so
// that a later table cannot drop a version declared in an earlier one.
type parsedManifest struct {
	id               string
	dependencies     Dependencies
	targetDeps       []Dependencies
	workspaceDeps    Dependencies
	members          []string
	workspaceVersion string
}

// parseRootCargoTOML parses the top-level Cargo.toml and every workspace member.
// Dependencies are returned as a list rather than a map keyed by name.
func (a cargoAnalyzer) parseRootCargoTOML(fsys fs.FS, filePath string) (string, []string, []cargoDependency, error) {
	root, err := a.parseCargoTOML(fsys, filePath, "")
	if err != nil {
		return "", nil, nil, xerrors.Errorf("unable to parse %s: %w", filePath, err)
	}

	workspace := dependencyTable(root.workspaceDeps)
	inherited := set.New[string]()
	deps := manifestDependencies(root, workspace, inherited)

	// According to Cargo workspace RFC, workspaces can't be nested:
	// https://github.com/nox/rust-rfcs/blob/master/text/1525-cargo-workspace.md#validating-a-workspace
	// Members inherit the root [workspace.dependencies] table.
	workspaces, memberDeps := a.memberDependencies(fsys, filePath, root, workspace, inherited)
	deps = append(deps, memberDeps...)
	deps = append(deps, unusedWorkspaceDependencies(root.id, workspace, inherited)...)

	return root.id, workspaces, deps, nil
}

func (a cargoAnalyzer) memberDependencies(fsys fs.FS, filePath string, root parsedManifest, workspace map[string]cargoDependency, inherited set.Set[string]) ([]string, []cargoDependency) {
	var workspaces []string
	var deps []cargoDependency
	for _, member := range root.members {
		memberPath := path.Join(path.Dir(filePath), member, types.CargoToml)

		// Cargo workspaces can be globs:
		// https://github.com/rust-lang/cargo/pull/3979
		resolvedPaths, err := fs.Glob(fsys, memberPath)
		if err != nil {
			a.logger.Warn("Invalid glob pattern in Cargo.toml member paths", log.String("member_path", memberPath), log.Err(err))
			continue
		}
		if len(resolvedPaths) == 0 {
			a.logger.Warn("Unable to find matching Cargo.toml files", log.String("member_path", memberPath))
			continue
		}

		for _, pkg := range resolvedPaths {
			manifest, err := a.parseCargoTOML(fsys, pkg, root.workspaceVersion)
			if err != nil {
				a.logger.Warn("Unable to parse Cargo.toml", log.String("member_path", pkg), log.Err(err))
				continue
			}
			workspaces = append(workspaces, manifest.id)
			deps = append(deps, manifestDependencies(manifest, workspace, inherited)...)
		}
	}
	return workspaces, deps
}

// manifestDependencies collects [dependencies] and each [target.*.dependencies]
// table. `{ workspace = true }` is replaced by the root workspace spec and
// tagged with the package that inherits it.
func manifestDependencies(manifest parsedManifest, workspace map[string]cargoDependency, inherited set.Set[string]) []cargoDependency {
	deps := appendDependencyTable(nil, manifest.dependencies, manifest.id, workspace, inherited)
	for _, table := range manifest.targetDeps {
		deps = appendDependencyTable(deps, table, manifest.id, workspace, inherited)
	}
	return deps
}

func appendDependencyTable(dst []cargoDependency, table Dependencies, declarer string, workspace map[string]cargoDependency, inherited set.Set[string]) []cargoDependency {
	for _, name := range slices.Sorted(maps.Keys(table)) {
		dep, inherit, ok := parseDependencyEntry(name, table[name])
		if !ok {
			continue
		}
		if inherit {
			spec, found := workspace[name]
			if !found {
				continue
			}
			inherited.Append(name)
			spec.declarer = declarer
			dst = append(dst, spec)
			continue
		}
		dep.declarer = declarer
		dst = append(dst, dep)
	}
	return dst
}

// unusedWorkspaceDependencies keeps [workspace.dependencies] entries that no
// package inherits with `workspace = true`. Existing fixtures treat those
// entries as direct dependencies even without an inheriting package.
func unusedWorkspaceDependencies(rootID string, workspace map[string]cargoDependency, inherited set.Set[string]) []cargoDependency {
	var deps []cargoDependency
	for _, name := range slices.Sorted(maps.Keys(workspace)) {
		if inherited.Contains(name) {
			continue
		}
		dep := workspace[name]
		dep.declarer = rootID
		dep.fromWorkspace = true
		deps = append(deps, dep)
	}
	return deps
}

func dependencyTable(table Dependencies) map[string]cargoDependency {
	parsed := make(map[string]cargoDependency, len(table))
	for _, name := range slices.Sorted(maps.Keys(table)) {
		dep, inherit, ok := parseDependencyEntry(name, table[name])
		if !ok || inherit {
			continue
		}
		parsed[name] = dep
	}
	return parsed
}

// parseDependencyEntry parses one Cargo.toml dependency.
// inherit is true for `{ workspace = true }`, which has no version of its own.
// Matching that entry like a git/path dependency can select another version
// from the same package's dev-dependencies.
func parseDependencyEntry(name string, value any) (dep cargoDependency, inherit, ok bool) {
	switch ver := value.(type) {
	case string:
		// e.g. regex = "1.5"
		return cargoDependency{Name: name, Constraint: ver}, false, true
	case map[string]any:
		// e.g. serde = { version = "1.0", features = ["derive"] }
		// or tantivy-fst = { git = "..." } / local = { path = "..." } without a version
		if ws, isBool := ver["workspace"].(bool); isBool && ws {
			return cargoDependency{}, true, true
		}
		constraint, _ := ver["version"].(string)
		// A renamed dependency (e.g. rc = { package = "rand_core" }) keeps the
		// alias as the table key and is matched by the real package name, so
		// several versions of one crate can be declared side by side.
		pkgName, isString := ver["package"].(string)
		if !isString || pkgName == "" {
			pkgName = name
		}
		return cargoDependency{Name: pkgName, Constraint: constraint}, false, true
	default:
		return cargoDependency{}, false, false
	}
}

// targetDependencyTables returns each [target.*.dependencies] table.
// The same name can be declared at another version for a different target,
// and Cargo keeps both, so the tables must not be merged.
func targetDependencyTables(target map[string]map[string]Dependencies) []Dependencies {
	var tables []Dependencies
	for _, cfg := range slices.Sorted(maps.Keys(target)) {
		deps := target[cfg]["dependencies"]
		if len(deps) == 0 {
			continue
		}
		tables = append(tables, deps)
	}
	return tables
}

// versionlessLockDeps is the set of Cargo.lock dependencies a declaration
// without a version may match. Package-level git/path dependencies match only
// the declaring package. Uninherited [workspace.dependencies] match the root
// and every member.
func versionlessLockDeps(dep cargoDependency, root string, workspaces []string, pkgIDs map[string]types.Package) set.Set[string] {
	if dep.Constraint != "" {
		return nil
	}
	owners := []string{dep.declarer}
	if dep.fromWorkspace {
		owners = append([]string{root}, workspaces...)
	}
	return directLockDeps(pkgIDs, owners)
}

func directLockDeps(pkgIDs map[string]types.Package, ids []string) set.Set[string] {
	deps := set.New[string]()
	for _, id := range ids {
		pkg, ok := pkgIDs[id]
		if !ok {
			continue
		}
		deps.Append(pkg.DependsOn...)
	}
	return deps
}

func (a cargoAnalyzer) matchesDirectDependency(pkg types.Package, dep cargoDependency, root string, workspaces []string, versionless set.Set[string]) bool {
	if pkg.Name != dep.Name {
		return false
	}
	// Root and workspace packages are not external dependencies
	if pkg.ID == root || slices.Contains(workspaces, pkg.ID) {
		return false
	}
	// Without a version constraint (git/path), pick the candidate from Cargo.lock
	if dep.Constraint == "" && (versionless == nil || !versionless.Contains(pkg.ID)) {
		return false
	}

	match, err := a.matchVersion(pkg.Version, dep.Constraint)
	if err != nil {
		a.logger.Warn("Unable to match Cargo version", log.String("package", pkg.ID), log.Err(err))
		return false
	}
	return match
}

func (a cargoAnalyzer) walkIndirectDependencies(pkg types.Package, pkgIDs, deps map[string]types.Package) {
	for _, pkgID := range pkg.DependsOn {
		if _, ok := deps[pkgID]; ok {
			continue
		}

		dep, ok := pkgIDs[pkgID]
		if !ok {
			continue
		}

		dep.Indirect = true
		dep.Relationship = types.RelationshipIndirect
		deps[dep.ID] = dep
		a.walkIndirectDependencies(dep, pkgIDs, deps)
	}
}

// cf. https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html
func (a cargoAnalyzer) matchVersion(currentVersion, constraint string) (bool, error) {
	if constraint == "" {
		return true, nil
	}

	// `` == `^` - https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#caret-requirements
	// Add `^` for correct version comparison
	//   - 1.2.3 -> ^1.2.3
	//   - 1.2.* -> 1.2.*
	//   - ^1.2  -> ^1.2
	if _, err := goversion.Parse(constraint); err == nil {
		constraint = fmt.Sprintf("^%s", constraint)
	}

	ver, err := semver.Parse(currentVersion)
	if err != nil {
		return false, xerrors.Errorf("version error (%s): %s", currentVersion, err)
	}

	c, err := semver.NewConstraints(constraint)
	if err != nil {
		return false, xerrors.Errorf("constraint error (%s): %s", currentVersion, err)
	}

	return c.Check(ver), nil
}

func (a cargoAnalyzer) parseCargoTOML(fsys fs.FS, filePath, workspaceVersion string) (parsedManifest, error) {
	// Parse Cargo.toml
	f, err := fsys.Open(filePath)
	if err != nil {
		return parsedManifest{}, xerrors.Errorf("file open error: %w", err)
	}
	defer func() { _ = f.Close() }()

	var tomlFile cargoToml
	if _, err = toml.NewDecoder(f).Decode(&tomlFile); err != nil {
		return parsedManifest{}, xerrors.Errorf("toml decode error: %w", err)
	}

	// https://rust-lang.github.io/rfcs/2906-cargo-workspace-deduplicate.html
	if workspaceVersion == "" {
		workspaceVersion = tomlFile.Workspace.Package.Version
	}

	// https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#platform-specific-dependencies
	// https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#inheriting-a-dependency-from-a-workspace
	// https://doc.rust-lang.org/cargo/reference/workspaces.html#the-members-and-exclude-fields
	return parsedManifest{
		id:               a.packageID(tomlFile, packageVersion(tomlFile.Package.Version, workspaceVersion)),
		dependencies:     tomlFile.Dependencies,
		targetDeps:       targetDependencyTables(tomlFile.Target),
		workspaceDeps:    tomlFile.Workspace.Dependencies,
		members:          tomlFile.Workspace.Members,
		workspaceVersion: workspaceVersion,
	}, nil
}

func packageVersion(raw any, workspaceVersion string) string {
	switch ver := raw.(type) {
	// In case of purely virtual cargo workspace version only lives in `workspace.package.version`
	case nil:
		return workspaceVersion
	// We assume a proper version string was used, like: `0.1.0`
	// Empty version is not allowed in Cargo.toml
	// cf. https://github.com/aquasecurity/trivy/pull/10011#discussion_r2740743095
	case string:
		return ver
	// There are cases when `package.version` uses `version.workspace = true`,
	// which must inherit the version from `workspace.version` or workspaceVersion (from root Cargo.toml)
	case map[string]any:
		if verWorkspace, found := ver["workspace"]; found {
			if wv, ok := verWorkspace.(bool); ok && wv {
				return workspaceVersion
			}
		}
	}
	return ""
}

// packageID builds PackageID by Package name and version.
// If name is empty - use hash of cargoToml.
func (a cargoAnalyzer) packageID(cargoToml cargoToml, pkgVersion string) string {
	if cargoToml.Package.Name != "" {
		return dependency.ID(types.Cargo, cargoToml.Package.Name, pkgVersion)
	}

	hash, err := hashstructure.Hash(cargoToml, hashstructure.FormatV2, &hashstructure.HashOptions{
		ZeroNil:         true,
		IgnoreZeroValue: true,
	})
	if err != nil {
		a.logger.Warn("unable to hash package", log.String("package", cargoToml.Package.Name), log.Err(err))
	}

	return strconv.FormatUint(hash, 16)
}
