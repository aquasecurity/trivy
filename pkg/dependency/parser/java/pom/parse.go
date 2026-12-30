package pom

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/go-multierror"
	"github.com/mitchellh/hashstructure/v2"
	"github.com/samber/lo"
	"golang.org/x/net/html/charset"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/dependency"
	"github.com/aquasecurity/trivy/pkg/dependency/parser/utils"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/log"
	"github.com/aquasecurity/trivy/pkg/set"
	"github.com/aquasecurity/trivy/pkg/types"
	xhttp "github.com/aquasecurity/trivy/pkg/x/http"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
	xslices "github.com/aquasecurity/trivy/pkg/x/slices"
	xsync "github.com/aquasecurity/trivy/pkg/x/sync"
)

type options struct {
	offline           bool
	defaultRepo       repository
	settingsRepos     []repository
	configFileMirrors map[string][]string
}

type option func(*options)

func WithOffline(offline bool) option {
	return func(opts *options) {
		opts.offline = offline
	}
}

// WithConfigFileMirrors injects Maven mirrors from Trivy's config file:
// each source repository URL maps to an ordered list of fallback mirror URLs.
func WithConfigFileMirrors(mirrors map[string][]string) option {
	return func(opts *options) {
		opts.configFileMirrors = mirrors
	}
}

func WithDefaultRepo(repoURL string, releaseEnabled, snapshotEnabled bool) option {
	return func(opts *options) {
		u, _ := url.Parse(repoURL)
		opts.defaultRepo = repository{
			id:              mavenCentralRepoID,
			url:             *u,
			releaseEnabled:  releaseEnabled,
			snapshotEnabled: snapshotEnabled,
		}
	}
}

// SettingsRepo is a repository injected via WithSettingsRepos.
// ID is needed so that <mirror> rules like <mirrorOf>my-repo</mirrorOf> can
// match by exact repository id; wildcard and external:* match without it.
type SettingsRepo struct {
	ID  string
	URL string
}

func WithSettingsRepos(repos []SettingsRepo, releaseEnabled, snapshotEnabled bool) option {
	return func(opts *options) {
		opts.settingsRepos = xslices.Map(repos, func(r SettingsRepo) repository {
			u, _ := url.Parse(r.URL)
			return repository{
				id:              r.ID,
				url:             *u,
				releaseEnabled:  releaseEnabled,
				snapshotEnabled: snapshotEnabled,
			}
		})
	}
}

type Parser struct {
	logger          *log.Logger
	rootPath        string
	cache           pomCache
	importCache     pomCache        // POMs imported into dependencyManagement are resolved without dependencies, so they are cached separately
	notFoundPOMs    set.Set[string] // POMs for which remote repositories returned a 4xx response other than 429, keyed by repository URL and POM path
	localRepository string
	remoteRepos     repositories
	offline         bool
	servers         []Server
	mirrors         mirrors
	httpClient      *http.Client
}

func NewParser(filePath string, opts ...option) *Parser {
	o := &options{
		offline:     false,
		defaultRepo: mavenCentralRepo,
	}

	s := readSettings()
	o.settingsRepos = s.effectiveRepositories()
	localRepository := s.LocalRepository
	if localRepository == "" {
		homeDir, _ := os.UserHomeDir()
		localRepository = filepath.Join(homeDir, ".m2", "repository")
	}

	for _, opt := range opts {
		opt(o)
	}

	remoteRepos := repositories{
		defaultRepo: o.defaultRepo,
		settings:    o.settingsRepos,
	}

	var httpOpts xhttp.Options
	if len(s.Proxies) > 0 {
		httpOpts.Proxy = func(req *http.Request) (*url.URL, error) {
			protocol := req.URL.Scheme
			proxies := s.effectiveProxies(protocol, req.URL.Hostname())
			// No Maven proxy -> fallback to environment
			if len(proxies) == 0 {
				return http.ProxyFromEnvironment(req)
			}
			// proxy retrieves the first active proxy matching the requested protocol.
			// Maven evaluates proxies in order and uses the first one that matches,
			// allowing for protocol-specific proxy configuration (e.g., http, https).
			proxy := proxies[0]

			proxyURL := &url.URL{
				Scheme: proxy.Protocol,
				Host:   net.JoinHostPort(proxy.Host, proxy.Port),
			}
			if proxy.Username != "" && proxy.Password != "" {
				proxyURL.User = url.UserPassword(proxy.Username, proxy.Password)
			}
			return proxyURL, nil
		}
	}

	tr := xhttp.NewTransport(httpOpts)

	return &Parser{
		logger:          log.WithPrefix("pom"),
		rootPath:        filepath.Clean(filePath),
		cache:           newPOMCache(),
		importCache:     newPOMCache(),
		notFoundPOMs:    set.New[string](),
		localRepository: localRepository,
		remoteRepos:     remoteRepos,
		offline:         o.offline,
		servers:         s.Servers,
		mirrors:         resolveMirrors(s.Mirrors, s.Servers, o.configFileMirrors),
		httpClient: &http.Client{
			Transport: tr.Build(),
		},
	}
}

// mirrorFor returns the ordered list of repositories to try for repo, after applying
// the configured mirrors in two passes:
//
//  1. settings.xml <mirror> entries — the first matching mirror replaces repo (Maven
//     first-match; no chaining within this source).
//  2. config-file mirrors — if an entry matches repo's URL, repo expands into one
//     candidate per listed mirror, in order (fallbacks).
//
// The two passes chain: pass 2 runs on the URL rewritten by pass 1, so a settings.xml
// mapping repo1->repo2 followed by a config-file mapping repo2->repo3 resolves repo1 to
// repo3. When both map the same repo, settings.xml wins (it rewrites first, so pass 2 no
// longer matches). With no match, the single element repo is returned unchanged.
func (p *Parser) mirrorFor(repo repository) []repository {
	// Pass 1: settings.xml mirrors (a single mirror, Maven first-match).
	for _, m := range p.mirrors.settings {
		if !m.matches(repo.id, &repo.url) {
			continue
		}
		repo = repository{
			id:              m.id,
			url:             m.url,
			releaseEnabled:  repo.releaseEnabled,
			snapshotEnabled: repo.snapshotEnabled,
		}
		break
	}

	// Pass 2: config-file mirrors, looked up by the current repository URL.
	// Each listed mirror becomes a fallback candidate.
	if len(p.mirrors.configFile) > 0 {
		if targets, ok := p.mirrors.configFile[mirrorKey(repo.url)]; ok {
			return lo.Map(targets, func(target url.URL, _ int) repository {
				r := repo
				r.url = target
				return r
			})
		}
	}

	return []repository{repo}
}

func (p *Parser) Parse(ctx context.Context, r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	content, err := parsePom(r, true)
	if err != nil {
		return nil, nil, xerrors.Errorf("failed to parse POM: %w", err)
	}

	root := &pom{
		filePath: p.rootPath,
		content:  content,
	}

	// Analyze root POM
	result, err := p.analyze(ctx, root, analysisOptions{
		rootFilePath: p.rootPath,
	})
	if err != nil {
		return nil, nil, xerrors.Errorf("analyze error (%s): %w", p.rootPath, err)
	}

	// Cache root POM
	p.cache.put(result.artifact, result)

	rootArt := result.artifact
	rootArt.Relationship = ftypes.RelationshipRoot

	return p.parseRoot(ctx, rootArt, set.New[string]())
}

// nolint: gocyclo
func (p *Parser) parseRoot(ctx context.Context, root artifact, uniqModules set.Set[string]) ([]ftypes.Package, []ftypes.Dependency, error) {
	if root.RootFilePath == "" {
		return nil, nil, xerrors.New("root file path is required for package ID generation")
	}

	// Prepare a queue for dependencies
	queue := newArtifactQueue()

	// Enqueue root POM
	root.Module = false
	queue.enqueue(root)

	var (
		pkgs              ftypes.Packages
		deps              ftypes.Dependencies
		rootDepManagement []pomDependency
		uniqArtifacts     = make(map[string]artifact)
		uniqDeps          = make(map[string][]string)
	)

	// Iterate direct and transitive dependencies
	for !queue.IsEmpty() {
		art := queue.dequeue()

		// Modules should be handled separately so that they can have independent dependencies.
		// It means multi-module allows for duplicate dependencies.
		if art.Module {
			id := packageID(art.Name(), art.Version.String(), art.RootFilePath)
			if uniqModules.Contains(id) {
				continue
			}
			uniqModules.Append(id)

			modulePkgs, moduleDeps, err := p.parseRoot(ctx, art, uniqModules)
			if err != nil {
				return nil, nil, err
			}

			pkgs = append(pkgs, modulePkgs...)
			if moduleDeps != nil {
				deps = append(deps, moduleDeps...)
			}
			continue
		}

		// For soft requirements, skip dependency resolution that has already been resolved.
		if uniqueArt, ok := uniqArtifacts[art.key()]; ok {
			if !uniqueArt.Version.shouldOverride(art.Version) {
				continue
			}
			// mark artifact as Direct, if saved artifact is Direct
			// take a look `hard requirement for the specified version` test
			if uniqueArt.Relationship == ftypes.RelationshipRoot ||
				uniqueArt.Relationship == ftypes.RelationshipWorkspace ||
				uniqueArt.Relationship == ftypes.RelationshipDirect {
				art.Relationship = uniqueArt.Relationship
			}
			// We don't need to overwrite dependency location for hard links
			if uniqueArt.Locations != nil {
				art.Locations = uniqueArt.Locations
			}
		}

		result, err := p.resolve(ctx, art, rootDepManagement, false)
		if err != nil {
			return nil, nil, xerrors.Errorf("resolve error (%s): %w", art, err)
		}

		if art.Relationship == ftypes.RelationshipRoot || art.Relationship == ftypes.RelationshipWorkspace {
			// Managed dependencies in the root POM affect transitive dependencies
			rootDepManagement, err = p.resolveDepManagement(ctx, result.properties, result.dependencyManagement, result.artifact.Repositories, set.New[string]())
			if err != nil {
				return nil, nil, xerrors.Errorf("unable to resolve dep management: %w", err)
			}

			// mark its dependencies as "direct"
			result.dependencies = xslices.Map(result.dependencies, func(dep artifact) artifact {
				dep.Relationship = ftypes.RelationshipDirect
				return dep
			})
		}

		// Parse, cache, and enqueue modules.
		for _, relativePath := range result.modules {
			moduleArtifact, err := p.parseModule(ctx, result.filePath, relativePath)
			if err != nil {
				p.logger.Debug("Unable to parse the module",
					log.FilePath(result.filePath), log.Err(err))
				continue
			}

			queue.enqueue(moduleArtifact)
		}

		// Resolve transitive dependencies later
		queue.enqueue(result.dependencies...)

		// Offline mode may be missing some fields.
		if !art.IsEmpty() {
			// Override the version
			uniqArtifacts[art.key()] = artifact{
				GroupID:      art.GroupID,
				ArtifactID:   art.ArtifactID,
				Version:      art.Version,
				Type:         art.Type,
				Classifier:   art.Classifier,
				Licenses:     result.artifact.Licenses,
				Relationship: art.Relationship,
				Locations:    art.Locations,
			}

			// save only dependency keys
			// version will be determined later
			dependsOn := xslices.Map(result.dependencies, func(a artifact) string {
				return a.key()
			})
			uniqDeps[packageID(art.key(), art.Version.String(), root.RootFilePath)] = dependsOn
		}
	}

	// Convert to []ftypes.Package and []ftypes.Dependency
	pkgMap := make(map[string]ftypes.Package)
	depMap := make(map[string]set.Set[string])
	for key, art := range uniqArtifacts {
		pkgID := packageID(art.Name(), art.Version.String(), root.RootFilePath)
		if existing, ok := pkgMap[pkgID]; ok {
			if art.Relationship < existing.Relationship {
				existing.Relationship = art.Relationship
			}
			existing.Locations = append(existing.Locations, art.Locations...)
			pkgMap[pkgID] = existing
		} else {
			pkgMap[pkgID] = ftypes.Package{
				ID:           pkgID,
				Name:         art.Name(),
				Version:      art.Version.String(),
				Licenses:     art.Licenses,
				Relationship: art.Relationship,
				Locations:    art.Locations,
			}
		}

		// Convert dependency keys into dependency IDs
		artDepID := packageID(key, art.Version.String(), root.RootFilePath)
		dependsOn := lo.FilterMap(uniqDeps[artDepID], func(dependOnKey string, _ int) (string, bool) {
			depArt, ok := uniqArtifacts[dependOnKey]
			if !ok {
				return "", false
			}
			ver := depArt.Version.String()
			return packageID(depArt.Name(), ver, root.RootFilePath), ver != ""
		})

		// `mvn` shows modules separately from the root package and does not show module nesting.
		// So we can add all modules as dependencies of root package.
		if art.Relationship == ftypes.RelationshipRoot {
			dependsOn = append(dependsOn, uniqModules.Items()...)
		}

		if len(dependsOn) > 0 {
			if _, ok := depMap[pkgID]; !ok {
				depMap[pkgID] = set.New[string]()
			}
			depMap[pkgID].Append(dependsOn...)
		}
	}

	for pkgID, pkg := range pkgMap {
		pkgs = append(pkgs, pkg)
		if depSet, ok := depMap[pkgID]; ok {
			dependsOn := depSet.Items()
			sort.Strings(dependsOn)
			deps = append(deps, ftypes.Dependency{
				ID:        pkgID,
				DependsOn: dependsOn,
			})
		}
	}

	sort.Sort(pkgs)
	sort.Sort(deps)

	return pkgs, deps, nil
}

func (p *Parser) parseModule(ctx context.Context, currentPath, relativePath string) (artifact, error) {
	// modulePath: "root/" + "module/" => "root/module"
	module, err := p.openRelativePom(currentPath, relativePath)
	if err != nil {
		return artifact{}, xerrors.Errorf("unable to open the relative path: %w", err)
	}

	// As in Maven, repositories of an aggregator POM are not used for its modules,
	// unless the module inherits them from the aggregator POM as its parent.
	result, err := p.analyze(ctx, module, analysisOptions{
		rootFilePath: module.filePath,
	})
	if err != nil {
		return artifact{}, xerrors.Errorf("analyze error: %w", err)
	}

	moduleArtifact := module.artifact()
	moduleArtifact.Module = true
	moduleArtifact.RootFilePath = module.filePath
	moduleArtifact.Relationship = ftypes.RelationshipWorkspace

	p.cache.put(moduleArtifact, result)

	return moduleArtifact, nil
}

func (p *Parser) resolve(ctx context.Context, art artifact, rootDepManagement []pomDependency, isImportedArt bool) (analysisResult, error) {
	cache := p.cache
	if isImportedArt {
		cache = p.importCache
	}

	// If the artifact is found in cache, it is returned.
	if result := cache.get(art); result != nil {
		return *result, nil
	}

	// We can't resolve a dependency without a version.
	// So let's just keep this dependency.
	if art.Version.String() == "" {
		return analysisResult{
			artifact: art,
		}, nil
	}

	p.logger.Debug("Resolving...", log.String("group_id", art.GroupID),
		log.String("artifact_id", art.ArtifactID), log.String("version", art.Version.String()))
	pomContent, err := p.tryRepository(ctx, art.GroupID, art.ArtifactID, art.Version.String(), art.Repositories)
	if err != nil {
		if shouldReturnError(err) {
			return analysisResult{}, err
		}
		p.logger.Debug("Repository error", log.Err(err))
	}

	result, err := p.analyze(ctx, pomContent, analysisOptions{
		exclusions:       art.Exclusions,
		depManagement:    rootDepManagement,
		rootFilePath:     art.RootFilePath,
		repositories:     art.Repositories,
		skipDependencies: isImportedArt,
	})
	if err != nil {
		return analysisResult{}, xerrors.Errorf("analyze error: %w", err)
	}

	// As in Maven, an imported (from depManagement) POM that was not found is not cached,
	// because another POM importing it may declare other repositories where it can be found.
	if pomContent != nil || !isImportedArt {
		cache.put(art, result)
	}
	return result, nil
}

type analysisResult struct {
	filePath             string
	artifact             artifact
	dependencies         []artifact
	dependencyManagement []pomDependency // Keep the order of dependencies in 'dependencyManagement'
	properties           map[string]string
	modules              []string
}

type analysisOptions struct {
	exclusions       set.Set[string]
	depManagement    []pomDependency // from the root POM
	rootFilePath     string          // File path of the root POM or module POM
	repositories     []repository    // Repositories from upper-level POMs
	skipDependencies bool            // skipDependencies skips resolving dependencies, e.g. for POMs imported into dependencyManagement
}

func (p *Parser) analyze(ctx context.Context, pom *pom, opts analysisOptions) (analysisResult, error) {
	if pom.nil() {
		return analysisResult{}, nil
	}
	if opts.exclusions == nil {
		opts.exclusions = set.New[string]()
	}

	// Resolve parent POM
	if err := p.resolveParent(ctx, pom, opts.repositories); err != nil {
		return analysisResult{}, xerrors.Errorf("pom resolve error: %w", err)
	}

	// Repositories of this POM, including the ones from its parent POMs
	pomRepos := pom.repositories(p.servers)

	// As in Maven, repositories of this POM take precedence over the ones with the same ID from upper-level POMs
	// when resolving the POMs it imports, but not when resolving its dependencies.
	// cf. https://github.com/apache/maven/blob/maven-3.9.9/maven-model-builder/src/main/java/org/apache/maven/model/building/DefaultModelBuilder.java#L402
	// cf. https://github.com/apache/maven-resolver/blob/maven-resolver-1.9.22/maven-resolver-impl/src/main/java/org/eclipse/aether/internal/impl/collect/df/DfDependencyCollector.java#L329-L332
	importRepos := mergeRepositories(pomRepos, opts.repositories)
	opts.repositories = mergeRepositories(opts.repositories, pomRepos)

	// Resolve dependencies
	props := pom.properties()
	depManagement := pom.content.DependencyManagement.Dependencies.Dependency
	var deps []artifact
	if !opts.skipDependencies {
		var err error
		deps, err = p.parseDependencies(ctx, pom.content.Dependencies.Dependency, props, depManagement, importRepos, opts)
		if err != nil {
			return analysisResult{}, xerrors.Errorf("unable to parse dependencies: %w", err)
		}
		deps = p.filterDependencies(deps, opts.exclusions)
	}

	art := pom.artifact()
	art.RootFilePath = opts.rootFilePath
	art.Repositories = importRepos // used to resolve the POMs imported by this POM

	return analysisResult{
		filePath:             pom.filePath,
		artifact:             art,
		dependencies:         deps,
		dependencyManagement: depManagement,
		properties:           props,
		modules:              pom.content.Modules.Module,
	}, nil
}

// resolveParent resolves its parent POMs and inherits properties, dependencies, and dependencyManagement.
func (p *Parser) resolveParent(ctx context.Context, pom *pom, pomRepos []repository) error {
	if pom.nil() {
		return nil
	}

	// Parse parent POM
	// The parent POM is also searched in the repositories of this POM.
	// Repositories from child POMs take precedence over parent repositories with the same ID.
	pomRepos = mergeRepositories(pomRepos, pom.repositories(p.servers))
	parent, err := p.parseParent(ctx, pom.filePath, pom.content.Parent, pomRepos)
	if err != nil {
		return xerrors.Errorf("parent error: %w", err)
	}

	// Inherit values/properties from parent
	pom.inherit(parent)

	// Merge properties
	pom.content.Properties = p.mergeProperties(pom.content.Properties, parent.content.Properties)

	// Merge dependencyManagement with the following priority:
	// 1. Managed dependencies from this POM
	// 2. Managed dependencies from parent of this POM
	pom.content.DependencyManagement.Dependencies.Dependency = p.mergeDependencyManagements(
		pom.content.DependencyManagement.Dependencies.Dependency,
		parent.content.DependencyManagement.Dependencies.Dependency)

	// Merge dependencies
	pom.content.Dependencies.Dependency = p.mergeDependencies(
		pom.content.Dependencies.Dependency,
		parent.content.Dependencies.Dependency)

	// Merge repositories.
	// A repository disabled in this POM also hides the one with the same ID from the parent POM.
	pom.content.Repositories = mergePomRepositories(pom.content.Repositories, parent.content.Repositories)

	return nil
}

func (p *Parser) mergeDependencyManagements(depManagements ...[]pomDependency) []pomDependency {
	uniq := set.New[string]()
	var depManagement []pomDependency
	// The preceding argument takes precedence.
	for _, dm := range depManagements {
		for _, dep := range dm {
			if uniq.Contains(dep.key()) {
				continue
			}
			depManagement = append(depManagement, dep)
			uniq.Append(dep.key())
		}
	}
	return depManagement
}

func (p *Parser) parseDependencies(ctx context.Context, deps []pomDependency, props map[string]string, depManagement []pomDependency,
	importRepos []repository, opts analysisOptions,
) ([]artifact, error) {
	// Imported POMs often have no dependencies, so dependencyManagement resolution can be skipped.
	if len(deps) == 0 {
		return nil, nil
	}

	var err error
	// Resolve dependencyManagement
	depManagement, err = p.resolveDepManagement(ctx, props, depManagement, importRepos, set.New[string]())
	if err != nil {
		return nil, xerrors.Errorf("unable to resolve dep management: %w", err)
	}

	rootDepManagement := opts.depManagement
	var dependencies []artifact
	for _, d := range deps {
		// Resolve dependencies
		d = d.Resolve(props, depManagement, rootDepManagement)

		if (d.Scope != "" && d.Scope != "compile" && d.Scope != "runtime") || d.Optional {
			continue
		}

		dependencies = append(dependencies, d.ToArtifact(opts))
	}
	return dependencies, nil
}

// resolveDepManagement resolves depManagement, including imported POMs.
// It returns resolved depManagement with variables evaluated.
// imported tracks POMs in the current chain of imports to break import cycles.
// As in Maven, a POM is removed from it after its import is resolved,
// so a previously not found POM can be resolved again when imported by another POM
// (e.g. with other repositories).
// cf. https://github.com/apache/maven/blob/maven-3.9.9/maven-model-builder/src/main/java/org/apache/maven/model/building/DefaultModelBuilder.java#L1259
// It continues to resolve even if an error occurs while resolving an imported POM,
// but it returns an error if a context is canceled or the deadline is exceeded.
func (p *Parser) resolveDepManagement(ctx context.Context, props map[string]string, depManagement []pomDependency,
	repos []repository, imported set.Set[string],
) ([]pomDependency, error) {
	var newDepManagement, imports []pomDependency
	for _, dep := range depManagement {
		// cf. https://howtodoinjava.com/maven/maven-dependency-scopes/#import
		if dep.Scope == "import" {
			imports = append(imports, dep)
		} else {
			// Evaluate variables
			newDepManagement = append(newDepManagement, dep.Resolve(props, nil, nil))
		}
	}

	// Managed dependencies with a scope of "import" should be processed after other managed dependencies.
	// cf. https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html#importing-dependencies
	for _, imp := range imports {
		art := newArtifact(imp.GroupID, imp.ArtifactID, imp.Version, nil, props)
		if imported.Contains(art.String()) {
			p.logger.Debug("Skipping import cycle", log.String("artifact", art.String()))
			continue
		}
		imported.Append(art.String())
		art.Repositories = slices.Clone(repos) // avoid sharing

		// As in Maven, only dependencyManagement of the imported POM is used,
		// so its dependencies, including ones inherited from parent POMs, are not resolved.
		// Resolving them would resolve their dependencyManagement and could import the same POM again,
		// bypassing the check for import cycles.
		// cf. https://github.com/apache/maven/blob/maven-3.9.9/maven-model-builder/src/main/java/org/apache/maven/model/building/DefaultModelBuilder.java#L1241
		result, err := p.resolve(ctx, art, nil, true)
		if shouldReturnError(err) {
			return nil, err
		} else if err != nil || result.artifact.IsEmpty() {
			imported.Remove(art.String())
			continue
		}

		// We need to recursively check all nested depManagements,
		// so that we don't miss dependencies on nested depManagements with `Import` scope.
		newProps := utils.MergeMaps(props, result.properties)
		result.dependencyManagement, err = p.resolveDepManagement(ctx, newProps, result.dependencyManagement, result.artifact.Repositories, imported)
		if err != nil {
			return nil, err
		}
		imported.Remove(art.String())
		for k, dd := range result.dependencyManagement {
			// Evaluate variables and overwrite dependencyManagement
			result.dependencyManagement[k] = dd.Resolve(newProps, nil, nil)
		}
		newDepManagement = p.mergeDependencyManagements(newDepManagement, result.dependencyManagement)
	}
	return newDepManagement, nil
}

func (p *Parser) mergeProperties(child, parent properties) properties {
	return lo.Assign(parent, child)
}

func (p *Parser) mergeDependencies(child, parent []pomDependency) []pomDependency {
	return lo.UniqBy(append(child, parent...), func(d pomDependency) string {
		return d.key()
	})
}

// mergeRepositories merges repositories in order of priority and removes repositories with duplicate IDs.
// Repositories without an ID are deduplicated by URL.
func mergeRepositories(repos ...[]repository) []repository {
	return lo.UniqBy(slices.Concat(repos...), func(r repository) string {
		// Maven requires the repository ID, so fall back to the URL to keep repositories without one
		if r.id == "" {
			return r.url.String()
		}
		return r.id
	})
}

// mergePomRepositories merges repository declarations of a child POM and its parent POM by ID, the child taking precedence.
// cf. https://github.com/apache/maven/blob/maven-3.9.9/maven-model-builder/src/main/java/org/apache/maven/model/merge/MavenModelMerger.java#L237
func mergePomRepositories(child, parent []pomRepository) []pomRepository {
	return lo.UniqBy(slices.Concat(child, parent), func(r pomRepository) string {
		// Maven requires the repository ID, so fall back to the URL to keep repositories without one
		if r.ID == "" {
			return r.URL
		}
		return r.ID
	})
}

func (p *Parser) filterDependencies(artifacts []artifact, exclusions set.Set[string]) []artifact {
	return lo.Filter(artifacts, func(art artifact, _ int) bool {
		return !excludeDep(exclusions, art)
	})
}

func excludeDep(exclusions set.Set[string], art artifact) bool {
	if exclusions.Contains(art.Name()) {
		return true
	}
	// Maven can use "*" in GroupID and ArtifactID fields to exclude dependencies
	// https://maven.apache.org/pom.html#exclusions
	for exlusion := range exclusions.Iter() {
		// exclusion format - "<groupID>:<artifactID>"
		e := strings.Split(exlusion, ":")
		if (e[0] == art.GroupID || e[0] == "*") && (e[1] == art.ArtifactID || e[1] == "*") {
			return true
		}
	}
	return false
}

func (p *Parser) parseParent(ctx context.Context, currentPath string, parent pomParent, pomRepos []repository) (*pom, error) {
	// Pass nil properties so that variables in <parent> are not evaluated.
	target := newArtifact(parent.GroupId, parent.ArtifactId, parent.Version, nil, nil)
	// if version is property (e.g. ${revision}) - we still need to parse this pom
	if target.IsEmpty() && !isProperty(parent.Version) {
		return &pom{content: &pomXML{}}, nil
	}

	logger := p.logger.With("artifact", target.String())
	logger.Debug("Start parent")
	defer logger.Debug("Exit parent")

	parentPOM, err := p.retrieveParent(ctx, currentPath, parent.RelativePath, target, pomRepos)
	if err != nil {
		if shouldReturnError(err) {
			return nil, err
		}
		logger.Debug("Parent POM not found", log.Err(err))
		return &pom{content: &pomXML{}}, nil
	}

	if err = p.resolveParent(ctx, parentPOM, pomRepos); err != nil {
		return nil, xerrors.Errorf("parent pom resolve error: %w", err)
	}

	return parentPOM, nil
}

func (p *Parser) retrieveParent(ctx context.Context, currentPath, relativePath string, target artifact, pomRepos []repository) (*pom, error) {
	var errs error

	// Try relativePath
	if relativePath != "" {
		pom, err := p.tryRelativePath(ctx, target, currentPath, relativePath, pomRepos)
		if err == nil {
			return pom, nil
		}
		errs = multierror.Append(errs, err)
	}

	// If not found, search the parent director
	pom, err := p.tryRelativePath(ctx, target, currentPath, "../pom.xml", pomRepos)
	if err == nil {
		return pom, nil
	}
	errs = multierror.Append(errs, err)

	// If not found, search local/remote remoteRepositories
	pom, err = p.tryRepository(ctx, target.GroupID, target.ArtifactID, target.Version.String(), pomRepos)
	if err == nil {
		return pom, nil
	}
	errs = multierror.Append(errs, err)

	// Reaching here means the POM wasn't found
	return nil, errs
}

func (p *Parser) tryRelativePath(ctx context.Context, parentArtifact artifact, currentPath, relativePath string, pomRepos []repository) (*pom, error) {
	parsedPOM, err := p.openRelativePom(currentPath, relativePath)
	if err != nil {
		return nil, err
	}

	// To avoid an infinite loop or parsing the wrong parent when using relatedPath or `../pom.xml`,
	// we need to compare GAV of `parentArtifact` (`parent` tag from base pom) and GAV of pom from `relativePath`.
	// See `compare ArtifactIDs for base and parent pom's` test for example.
	// But GroupID can be inherited from parent (`p.analyze` function is required to get the GroupID).
	// Version can contain a property (`p.analyze` function is required to get the GroupID).
	// So we can only match ArtifactID's.
	if parsedPOM.artifact().ArtifactID != parentArtifact.ArtifactID {
		return nil, xerrors.New("'parent.relativePath' points at wrong local POM")
	}
	if err := p.resolveParent(ctx, parsedPOM, pomRepos); err != nil {
		return nil, xerrors.Errorf("analyze error: %w", err)
	}

	if !parentArtifact.Equal(parsedPOM.artifact()) {
		return nil, xerrors.New("'parent.relativePath' points at wrong local POM")
	}

	return parsedPOM, nil
}

func (p *Parser) openRelativePom(currentPath, relativePath string) (*pom, error) {
	// e.g. child/pom.xml => child/
	dir := filepath.Dir(currentPath)

	// e.g. child + ../parent => parent/
	filePath := filepath.Join(dir, relativePath)

	isDir, err := isDirectory(filePath)
	if err != nil {
		return nil, err
	} else if isDir {
		// e.g. parent/ => parent/pom.xml
		filePath = filepath.Join(filePath, "pom.xml")
	}

	pom, err := p.openPom(filePath)
	if err != nil {
		return nil, xerrors.Errorf("failed to open %s: %w", filePath, err)
	}
	return pom, nil
}

func (p *Parser) openPom(filePath string) (*pom, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return nil, xerrors.Errorf("file open error (%s): %w", filePath, err)
	}
	defer f.Close()

	content, err := parsePom(f, false)
	if err != nil {
		return nil, xerrors.Errorf("failed to parse the local POM: %w", err)
	}
	return &pom{
		filePath: filePath,
		content:  content,
	}, nil
}

func (p *Parser) tryRepository(ctx context.Context, groupID, artifactID, version string, pomRepos []repository) (*pom, error) {
	if version == "" {
		return nil, xerrors.Errorf("Version missing for %s:%s", groupID, artifactID)
	}

	// Generate a proper path to the pom.xml
	// e.g. com.fasterxml.jackson.core, jackson-annotations, 2.10.0
	//      => com/fasterxml/jackson/core/jackson-annotations/2.10.0/jackson-annotations-2.10.0.pom
	paths := strings.Split(groupID, ".")
	paths = append(paths, artifactID, version, fmt.Sprintf("%s-%s.pom", artifactID, version))

	// Search local remoteRepositories
	loaded, err := p.loadPOMFromLocalRepository(paths)
	if err == nil {
		return loaded, nil
	}

	// Search remote remoteRepositories
	loaded, err = p.fetchPOMFromRemoteRepositories(ctx, paths, isSnapshot(version), pomRepos)
	if err == nil {
		return loaded, nil
		// We should return error if it's not "not found" error
	} else if shouldReturnError(err) {
		return nil, err
	}

	return nil, xerrors.Errorf("%s:%s:%s was not found in local/remote repositories", groupID, artifactID, version)
}

func (p *Parser) loadPOMFromLocalRepository(paths []string) (*pom, error) {
	paths = append([]string{p.localRepository}, paths...)
	localPath := filepath.Join(paths...)

	return p.openPom(localPath)
}

func (p *Parser) fetchPOMFromRemoteRepositories(ctx context.Context, paths []string, snapshot bool, pomRepos []repository) (*pom, error) {
	// Do not try fetching pom.xml from remote repositories in offline mode
	if p.offline {
		p.logger.Debug("Fetching the remote pom.xml is skipped")
		return nil, xerrors.New("offline mode")
	}

	seen := set.New[string]()
	// A 429 only skips the rate-limited mirror; all rate-limited targets are collected so they can
	// be returned if no other mirror serves the POM. A rate-limited mirror leaves the result unknown,
	// so the 429 wins over the "not found" that the remaining mirrors may have returned.
	var rateLimitTargets []rateLimitTarget
	// Try all remoteRepositories by following order:
	// 1. remoteRepositories from settings.xml
	// 2. remoteRepositories from pom.xml (passed as parameter)
	// 3. default remoteRepository (Maven Central for Release repository)
	for _, repo := range slices.Concat(p.remoteRepos.settings, pomRepos, []repository{p.remoteRepos.defaultRepo}) {
		// Route each repository through its mirrors; a config-file mirror may expand
		// one repository into several ordered fallback candidates.
		for _, candidate := range p.mirrorFor(repo) {
			// Skip Release only repositories for snapshot artifacts and vice versa.
			// This is checked before the URL is marked as seen, because repositories with
			// different policies may share a mirror.
			if snapshot && !candidate.snapshotEnabled || !snapshot && !candidate.releaseEnabled {
				continue
			}

			// After mirrorFor different source repositories may collapse to the same URL
			// (e.g. mirrorOf=*). Maven's aggregateRepositories deduplicates the post-mirror
			// set so a not-found artifact is fetched from each mirror only once; mirror by URL.
			if seen.Contains(candidate.url.String()) {
				continue
			}
			seen.Append(candidate.url.String())

			// As in Maven Resolver, a POM that a repository did not serve is not requested from it again.
			// cf. https://github.com/apache/maven-resolver/blob/maven-resolver-1.9.22/maven-resolver-impl/src/main/java/org/eclipse/aether/internal/impl/DefaultUpdateCheckManager.java#L183
			// Maven Resolver also remembers transfer errors, and Maven fails the build on them. Trivy
			// continues resolution without the POM instead, so only 4xx responses other than 429 are
			// remembered, while 429 and 5xx responses and network errors are not, and a later lookup can
			// succeed once the repository recovers.
			notFoundKey := candidate.url.String() + "|" + path.Join(paths...)
			if p.notFoundPOMs.Contains(notFoundKey) {
				continue
			}

			repoPaths := slices.Clone(paths) // Clone slice to avoid overwriting last element of `paths`
			if snapshot {
				pomFileName, err := p.fetchPomFileNameFromMavenMetadata(ctx, candidate, repoPaths)
				if err != nil {
					if target, ok := errors.AsType[*rateLimitTarget](err); ok {
						rateLimitTargets = append(rateLimitTargets, *target)
						continue
					}
					return nil, wrapWithRateLimitTargets(xerrors.Errorf("fetch maven-metadata.xml error: %w", err), rateLimitTargets)
				}
				// Use file name from `maven-metadata.xml` if it exists
				if pomFileName != "" {
					repoPaths[len(repoPaths)-1] = pomFileName
				}
			}
			fetched, err := p.fetchPOMFromRemoteRepository(ctx, candidate, repoPaths)
			switch {
			case errors.Is(err, errPOMNotFound):
				p.notFoundPOMs.Append(notFoundKey)
				continue
			case err != nil:
				if target, ok := errors.AsType[*rateLimitTarget](err); ok {
					rateLimitTargets = append(rateLimitTargets, *target)
					continue
				}
				return nil, wrapWithRateLimitTargets(xerrors.Errorf("fetch repository error: %w", err), rateLimitTargets)
			case fetched == nil:
				continue
			}
			return fetched, nil
		}
	}
	if len(rateLimitTargets) > 0 {
		return nil, newRateLimitError(rateLimitTargets)
	}
	return nil, xerrors.Errorf("the POM was not found in remote repositories")
}

func (p *Parser) remoteRepoRequest(ctx context.Context, repoURL url.URL, paths []string) (*http.Request, error) {
	paths = append([]string{repoURL.Path}, paths...)
	repoURL.Path = path.Join(paths...)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, repoURL.String(), http.NoBody)
	if err != nil {
		return nil, xerrors.Errorf("unable to create HTTP request: %w", err)
	}
	if repoURL.User != nil {
		password, _ := repoURL.User.Password()
		req.SetBasicAuth(repoURL.User.Username(), password)
	}

	return req, nil
}

// rejectedCredentialsRepos holds the repositories (by mirrorKey) already warned about.
// It is package-level because a parser is created per pom.xml, and lives as long as the process.
var rejectedCredentialsRepos xsync.Map[string, struct{}]

// logUnexpectedStatus logs a response other than 200 and 429.
// A 401/403 to a request with credentials is additionally warned about, once per repository.
func (p *Parser) logUnexpectedStatus(repo repository, reqURL *url.URL, statusCode int) {
	p.logger.Debug("Failed to fetch", log.String("url", reqURL.Redacted()), log.Int("statusCode", statusCode))

	if !repo.hasCredentials() || (statusCode != http.StatusUnauthorized && statusCode != http.StatusForbidden) {
		return
	}
	if _, warned := rejectedCredentialsRepos.LoadOrStore(mirrorKey(repo.url), struct{}{}); !warned {
		p.logger.Warn("Maven repository denied access with the configured credentials",
			log.String("id", repo.id), log.String("url", displayURL(repo.url)), log.Int("statusCode", statusCode))
	}
}

// fetchPomFileNameFromMavenMetadata fetches `maven-metadata.xml` file to detect file name of pom file.
func (p *Parser) fetchPomFileNameFromMavenMetadata(ctx context.Context, repo repository, paths []string) (string, error) {
	// Overwrite pom file name to `maven-metadata.xml`
	mavenMetadataPaths := slices.Clone(paths[:len(paths)-1]) // Clone slice to avoid shadow overwriting last element of `paths`
	mavenMetadataPaths = append(mavenMetadataPaths, "maven-metadata.xml")

	req, err := p.remoteRepoRequest(ctx, repo.url, mavenMetadataPaths)
	if err != nil {
		p.logger.Debug("Unable to create request", log.String("repo", repo.url.Redacted()), log.Err(err))
		return "", nil
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		if shouldReturnError(err) {
			return "", err
		}
		p.logger.Debug("Failed to fetch", log.String("url", req.URL.Redacted()), log.Err(err))
		return "", nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return "", newRateLimitTarget(req, resp)
	}
	if resp.StatusCode != http.StatusOK {
		p.logUnexpectedStatus(repo, req.URL, resp.StatusCode)
		return "", nil
	}

	mavenMetadata, err := parseMavenMetadata(resp.Body)
	if err != nil {
		// A timeout while reading the body is not invalid metadata.
		if shouldReturnError(err) {
			return "", err
		}
		// Invalid metadata does not block resolution: as for a non-200 response, the non-timestamped
		// POM is requested from this repository, and if it is not there, the remaining candidates,
		// which may serve valid metadata for the same artifact, are tried.
		p.logger.Warn("Invalid maven-metadata.xml", log.String("url", displayURL(*req.URL)), log.Err(err))
		return "", nil
	}

	var pomFileName string
	for _, sv := range mavenMetadata.Versioning.SnapshotVersions {
		if sv.Extension == "pom" {
			// mavenMetadataPaths[len(mavenMetadataPaths)-3] is always artifactID
			pomFileName = fmt.Sprintf("%s-%s.pom", mavenMetadataPaths[len(mavenMetadataPaths)-3], sv.Value)
		}
	}

	return pomFileName, nil
}

// errPOMNotFound is returned when a repository answers with a 4xx response other than 429 for the POM, such as 404 or 403, which is not expected to change on a later request.
var errPOMNotFound = xerrors.New("the POM was not found in the repository")

// fetchPOMFromRemoteRepository fetches the POM from the repository.
// It returns errPOMNotFound for a 4xx response other than 429, and a nil POM without an error for failures that may not persist, such as a 5xx response or a network error.
func (p *Parser) fetchPOMFromRemoteRepository(ctx context.Context, repo repository, paths []string) (*pom, error) {
	req, err := p.remoteRepoRequest(ctx, repo.url, paths)
	if err != nil {
		p.logger.Debug("Unable to create request", log.String("repo", repo.url.Redacted()), log.Err(err))
		return nil, nil
	}

	resp, err := p.httpClient.Do(req)
	if err != nil {
		if shouldReturnError(err) {
			return nil, err
		}
		p.logger.Debug("Failed to fetch", log.String("url", req.URL.Redacted()), log.Err(err))
		return nil, nil
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, newRateLimitTarget(req, resp)
	}
	if resp.StatusCode != http.StatusOK {
		p.logUnexpectedStatus(repo, req.URL, resp.StatusCode)
		if resp.StatusCode >= http.StatusBadRequest && resp.StatusCode < http.StatusInternalServerError {
			return nil, errPOMNotFound
		}
		return nil, nil
	}

	content, err := parsePom(resp.Body, false)
	if err != nil {
		// An invalid POM is not retried against another repository: once a repository claims to
		// have the artifact, Maven treats its (even broken) response as authoritative.
		p.logger.Warn("Invalid POM", log.String("url", displayURL(*req.URL)), log.Err(err))
		return nil, xerrors.Errorf("failed to parse the remote POM: %w", err)
	}

	return &pom{
		filePath: "", // from remote repositories
		content:  content,
	}, nil
}

func parsePom(r io.Reader, lineNumber bool) (*pomXML, error) {
	parsed := &pomXML{}
	decoder := xml.NewDecoder(r)
	decoder.CharsetReader = charset.NewReaderLabel
	if err := decoder.Decode(parsed); err != nil {
		return nil, xerrors.Errorf("xml decode error: %w", err)
	}
	if !lineNumber {
		for i := range parsed.Dependencies.Dependency {
			parsed.Dependencies.Dependency[i].StartLine = 0
			parsed.Dependencies.Dependency[i].EndLine = 0
		}
	}
	return parsed, nil
}

func parseMavenMetadata(r io.Reader) (*Metadata, error) {
	parsed := &Metadata{}
	decoder := xml.NewDecoder(r)
	decoder.CharsetReader = charset.NewReaderLabel
	if err := decoder.Decode(parsed); err != nil {
		return nil, xerrors.Errorf("xml decode error: %w", err)
	}
	return parsed, nil
}

func packageID(name, version, pomFilePath string) string {
	gav := dependency.ID(ftypes.Pom, name, version)
	v := map[string]any{
		"gav":  gav,
		"path": filepath.ToSlash(pomFilePath),
	}
	h, err := hashstructure.Hash(v, hashstructure.FormatV2, &hashstructure.HashOptions{
		ZeroNil:         true,
		IgnoreZeroValue: true,
	})
	if err != nil {
		log.Warn("Failed to calculate hash", log.Err(err))
		return gav // fallback to GAV only
	}
	// Append 8-character hash suffix
	return fmt.Sprintf("%s::%s", gav, strconv.FormatUint(h, 16)[:8])
}

// cf. https://github.com/apache/maven/blob/259404701402230299fe05ee889ecdf1c9dae816/maven-artifact/src/main/java/org/apache/maven/artifact/DefaultArtifact.java#L482-L486
func isSnapshot(ver string) bool {
	return strings.HasSuffix(ver, "SNAPSHOT") || ver == "LATEST"
}

func isDirectory(path string) (bool, error) {
	fileInfo, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return fileInfo.IsDir(), err
}

// shouldReturnError reports whether err should abort POM resolving.
// context.DeadlineExceeded and any *types.UserError stop the resolving to
// avoid producing a report with incomplete information; the error is then
// propagated up the stack.
func shouldReturnError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ue *types.UserError
	return errors.As(err, &ue)
}

// rateLimitTarget records a 429 response from a single remote request.
type rateLimitTarget struct {
	url        string
	retryAfter string
}

func (t *rateLimitTarget) Error() string {
	return fmt.Sprintf("429 Too Many Requests for %s", t.url)
}

func newRateLimitTarget(req *http.Request, resp *http.Response) *rateLimitTarget {
	return &rateLimitTarget{
		url:        displayURL(*req.URL),
		retryAfter: resp.Header.Get("Retry-After"),
	}
}

// rateLimitError wraps 429 Too Many Requests responses from remote Maven repositories.
// The wrapped *types.UserError is exposed via Unwrap so the top level still prints the
// clean 429 message.
type rateLimitError struct {
	err *types.UserError
}

func (e *rateLimitError) Error() string { return e.err.Error() }
func (e *rateLimitError) Unwrap() error { return e.err }

// formatRateLimitTargets lists the rate-limited URLs with their Retry-After values, one per line.
func formatRateLimitTargets(targets []rateLimitTarget) string {
	var lines []string
	for _, t := range targets {
		line := fmt.Sprintf("  - %s", t.url)
		if t.retryAfter != "" {
			line += fmt.Sprintf(" (Retry-After: %s)", t.retryAfter)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

// wrapWithRateLimitTargets appends the 429 responses collected before a later failure to that failure.
// Unlike newRateLimitError, it keeps the failure itself in the error chain, so that e.g. a timeout
// is neither hidden behind the *types.UserError nor loses the diagnostics.
func wrapWithRateLimitTargets(err error, targets []rateLimitTarget) error {
	if len(targets) == 0 {
		return err
	}
	return fmt.Errorf("%w\nBefore that, remote Maven repositories returned 429 Too Many Requests for:\n%s",
		err, formatRateLimitTargets(targets))
}

func newRateLimitError(targets []rateLimitTarget) *rateLimitError {
	return &rateLimitError{
		err: &types.UserError{
			Message: fmt.Sprintf(
				"remote Maven repositories returned 429 Too Many Requests for:\n%s\n"+
					"The repositories block all subsequent requests from this IP until the block clears.\n"+
					"To avoid this, populate the local Maven cache before scanning "+
					"(e.g. run `mvn dependency:resolve`, or `mvn install` for a multi-module project, and cache ~/.m2 in CI).",
				formatRateLimitTargets(targets),
			),
		},
	}
}
