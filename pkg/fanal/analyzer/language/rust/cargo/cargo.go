package cargo

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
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

	// IDs of packages that root and workspace packages depend on in Cargo.lock
	lockDeps := set.New[string]()
	for _, id := range append([]string{root}, workspaces...) {
		if pkg, ok := pkgIDs[id]; ok {
			lockDeps.Append(pkg.DependsOn...)
		}
	}

	// Identify direct dependencies
	pkgs := make(map[string]types.Package)
	for _, dep := range directDeps {
		for _, pkg := range app.Packages {
			if pkg.Name != dep.Name {
				continue
			}

			// Root and workspace packages are not external dependencies
			if pkg.ID == root || slices.Contains(workspaces, pkg.ID) {
				continue
			}

			// Without a version constraint (git/path), pick the candidate from Cargo.lock
			if dep.Constraint == "" && !resolvedFor(dep.Owner, pkg.ID, root, pkgIDs, lockDeps) {
				continue
			}

			if match, err := a.matchVersion(pkg.Version, dep.Constraint); err != nil {
				a.logger.Warn("Unable to match Cargo version", log.String("package", pkg.ID), log.Err(err))
				continue
			} else if match {
				// Mark as a direct dependency
				pkg.Indirect = false
				pkg.Relationship = types.RelationshipDirect
				pkgs[pkg.ID] = pkg
				break
			}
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

// cargoDependency is a dependency declared in Cargo.toml: the actual package name and its version constraint.
type cargoDependency struct {
	Name       string
	Constraint string
	Owner      string // ID of the root or workspace package that declares the dependency
}

// parseRootCargoTOML parses top-level Cargo.toml and returns dependencies.
// It also parses workspace members and their dependencies.
func (a cargoAnalyzer) parseRootCargoTOML(fsys fs.FS, filePath string) (string, []string, []cargoDependency, error) {
	rootPkg, deps, members, rootWorkspaceVersion, err := a.parseCargoTOML(fsys, filePath, "")
	if err != nil {
		return "", nil, nil, xerrors.Errorf("unable to parse %s: %w", filePath, err)
	}

	// According to Cargo workspace RFC, workspaces can't be nested:
	// https://github.com/nox/rust-rfcs/blob/master/text/1525-cargo-workspace.md#validating-a-workspace
	var workspaces []string
	for _, member := range members {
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
			memberPkg, memberDeps, _, _, err := a.parseCargoTOML(fsys, pkg, rootWorkspaceVersion)
			if err != nil {
				a.logger.Warn("Unable to parse Cargo.toml", log.String("member_path", pkg), log.Err(err))
				continue
			}
			workspaces = append(workspaces, memberPkg)

			// Members can depend on different versions of the same crate
			deps = append(deps, memberDeps...)
		}
	}

	return rootPkg, workspaces, deps, nil
}

// appendCargoDependencies appends dependencies from a Cargo.toml table as package names and version constraints.
func appendCargoDependencies(deps []cargoDependency, owner string, dependencies Dependencies) []cargoDependency {
	for name, value := range dependencies {
		switch ver := value.(type) {
		case string:
			// e.g. regex = "1.5"
			deps = append(deps, cargoDependency{Name: name, Constraint: ver, Owner: owner})
		case map[string]any:
			// e.g. regex = { workspace = true }
			// Inherited dependencies are already taken from [workspace.dependencies] of the root Cargo.toml.
			if inherited, _ := ver["workspace"].(bool); inherited {
				continue
			}
			// e.g. serde = { version = "1.0", features = ["derive"] }
			// or tantivy-fst = { git = "..." } / local = { path = "..." } without a version
			constraint, _ := ver["version"].(string)
			// A renamed dependency (e.g. rc = { package = "rand_core" }) is keyed by its alias,
			// so several versions of the same crate can be declared side by side.
			pkgName, ok := ver["package"].(string)
			if !ok {
				pkgName = name
			}
			deps = append(deps, cargoDependency{Name: pkgName, Constraint: constraint, Owner: owner})
		}
	}
	return deps
}

// resolvedFor checks whether the package is resolved in Cargo.lock as a dependency of the owner package.
// Root dependencies also include [workspace.dependencies] used by members,
// so dependencies of the root and all workspace packages are checked for them.
func resolvedFor(owner, pkgID, root string, pkgIDs map[string]types.Package, lockDeps set.Set[string]) bool {
	if ownerPkg, ok := pkgIDs[owner]; ok && owner != root {
		return slices.Contains(ownerPkg.DependsOn, pkgID)
	}
	return lockDeps.Contains(pkgID)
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

func (a cargoAnalyzer) parseCargoTOML(fsys fs.FS, filePath, workspaceVersion string) (string, []cargoDependency, []string, string, error) {
	// Parse Cargo.toml
	f, err := fsys.Open(filePath)
	if err != nil {
		return "", nil, nil, "", xerrors.Errorf("file open error: %w", err)
	}
	defer func() { _ = f.Close() }()

	var tomlFile cargoToml
	var pkgVersion string
	if _, err = toml.NewDecoder(f).Decode(&tomlFile); err != nil {
		return "", nil, nil, "", xerrors.Errorf("toml decode error: %w", err)
	}

	// https://rust-lang.github.io/rfcs/2906-cargo-workspace-deduplicate.html
	if workspaceVersion == "" {
		workspaceVersion = tomlFile.Workspace.Package.Version
	}

	switch ver := tomlFile.Package.Version.(type) {
	// In case of purely virtual cargo workspace version only lives in `workspace.package.version`
	case nil:
		pkgVersion = workspaceVersion
	// We assume a proper version string was used, like: `0.1.0`
	// Empty version is not allowed in Cargo.toml
	// cf. https://github.com/aquasecurity/trivy/pull/10011#discussion_r2740743095
	case string:
		pkgVersion = ver
	// There are cases when `package.version` uses `version.workspace = true`,
	// which must inherit the version from `workspace.version` or workspaceVersion (from root Cargo.toml)
	case map[string]any:
		if verWorkspace, found := ver["workspace"]; found {
			if wv, ok := verWorkspace.(bool); ok && wv {
				pkgVersion = workspaceVersion
			}
		}
	}

	pkgID := a.packageID(tomlFile, pkgVersion)

	// Declarations are not deduplicated: the same crate can be declared in several tables with different versions,
	// e.g. in [dependencies] and [target.'cfg(windows)'.dependencies].
	deps := appendCargoDependencies(nil, pkgID, tomlFile.Dependencies)

	// https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#platform-specific-dependencies
	for _, target := range tomlFile.Target {
		deps = appendCargoDependencies(deps, pkgID, target["dependencies"])
	}

	// https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#inheriting-a-dependency-from-a-workspace
	deps = appendCargoDependencies(deps, pkgID, tomlFile.Workspace.Dependencies)
	// https://doc.rust-lang.org/cargo/reference/workspaces.html#the-members-and-exclude-fields
	return pkgID, deps, tomlFile.Workspace.Members, workspaceVersion, nil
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
