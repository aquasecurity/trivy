package jar

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	mavenversion "github.com/masahiro331/go-mvn-version"
	"golang.org/x/net/html/charset"
	"golang.org/x/xerrors"

	"github.com/aquasecurity/trivy/pkg/digest"
	ftypes "github.com/aquasecurity/trivy/pkg/fanal/types"
	"github.com/aquasecurity/trivy/pkg/licensing"
	"github.com/aquasecurity/trivy/pkg/licensing/expression"
	"github.com/aquasecurity/trivy/pkg/log"
	xio "github.com/aquasecurity/trivy/pkg/x/io"
	xos "github.com/aquasecurity/trivy/pkg/x/os"
)

var (
	jarFileRegEx = regexp.MustCompile(`^([a-zA-Z0-9\._-]*[^-*])-(\d\S*(?:-SNAPSHOT)?).jar$`)
)

// manifestPath is where the JAR File Specification puts the manifest. java.util.jar.JarFile
// also accepts it in any letter case.
const manifestPath = "META-INF/MANIFEST.MF"

// maxManifestSize caps how much of a (decompressed) MANIFEST.MF is read,
// guarding against a decompression bomb. Real manifests are a few KB.
const maxManifestSize = 10 << 20 // 10 MiB

// maxPomSize caps how much of a (decompressed) embedded pom.xml is read
// into memory, guarding against a decompression bomb. Real embedded poms
// are a few KB.
const maxPomSize = 10 << 20 // 10 MiB

type Client interface {
	Exists(groupID, artifactID, version string) (bool, error)
	SearchBySHA1(sha1 string) (Properties, error)
	SearchByArtifactID(artifactID, version string) (string, error)
}

type Parser struct {
	logger                 *log.Logger
	rootFilePath           string
	offline                bool
	checksum               bool
	size                   int64
	licenseConfidenceLevel float64

	client Client
}

type Option func(*Parser)

func WithFilePath(filePath string) Option {
	return func(p *Parser) {
		p.rootFilePath = filePath
	}
}

func WithOffline(offline bool) Option {
	return func(p *Parser) {
		p.offline = offline
	}
}

// WithChecksum enables calculation of the SHA-1 digest for every archive
// (not only the ones that are looked up by SHA-1) and recording it on the package.
func WithChecksum(checksum bool) Option {
	return func(p *Parser) {
		p.checksum = checksum
	}
}

func WithSize(size int64) Option {
	return func(p *Parser) {
		p.size = size
	}
}

func WithLicenseClassifierConfidenceLevel(level float64) Option {
	return func(p *Parser) {
		p.licenseConfidenceLevel = level
	}
}

func NewParser(c Client, opts ...Option) *Parser {
	p := &Parser{
		logger: log.WithPrefix("jar"),
		client: c,
	}

	for _, opt := range opts {
		opt(p)
	}

	return p
}

func (p *Parser) Parse(_ context.Context, r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	pkgs, deps, err := p.parseArtifact(p.rootFilePath, p.size, r)
	if err != nil {
		return nil, nil, xerrors.Errorf("unable to parse %s: %w", p.rootFilePath, err)
	}
	return removePackageDuplicates(pkgs), deps, nil
}

func (p *Parser) parseArtifact(filePath string, size int64, r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	pkgs, deps, err := p.parsePackages(filePath, size, r)
	if err != nil {
		return nil, nil, err
	}

	// When a checksum is requested, every package must carry the digest of its
	// own file. Packages from nested archives (and the one resolved by
	// searchBySHA1) already have it, so fill in this archive's digest only for
	// the packages that are still missing one.
	if p.checksum {
		if err := fillArchiveDigest(pkgs, r); err != nil {
			return nil, nil, xerrors.Errorf("unable to set digest for %s: %w", filePath, err)
		}
	}

	return pkgs, deps, nil
}

func (p *Parser) parsePackages(filePath string, size int64, r xio.ReadSeekerAt) ([]ftypes.Package, []ftypes.Dependency, error) {
	p.logger.Debug("Parsing Java artifacts...", log.FilePath(filePath))

	// Try to extract artifactId and version from the file name
	// e.g. spring-core-5.3.4-SNAPSHOT.jar => sprint-core, 5.3.4-SNAPSHOT
	fileProps := parseFileName(filePath)

	pkgs, m, foundPomProps, licenseFile, err := p.traverseZip(size, r, fileProps)
	if err != nil {
		return nil, nil, xerrors.Errorf("zip error: %w", err)
	}

	// If pom.properties is found, it should be preferred than MANIFEST.MF.
	// Otherwise, resolve the artifact of the jar itself from MANIFEST.MF / SHA-1 / file name.
	// Such an artifact has no embedded pom.xml (maven-archiver writes pom.xml and
	// pom.properties together), so it carries no pom.xml license.
	if !foundPomProps {
		pkg, found, err := p.resolveArtifact(r, m, fileProps)
		if err != nil {
			return nil, nil, err
		}
		if found {
			pkgs = append(pkgs, pkg)
		}
	}

	// Attach licenses that depend on the jar's own artifact after it has been
	// resolved (it may have been added above from MANIFEST.MF / SHA-1 / file name).
	// Manifest licenses (Jenkins Plugin-License-Name and OSGi Bundle-License) are
	// cheap to parse, so they come before classifying a packed LICENSE file. Each
	// step only applies when no license has been set yet.
	attachManifestLicenses(pkgs, fileProps.FilePath, m.licenseNames())
	p.attachFileLicenses(pkgs, fileProps.FilePath, licenseFile)

	return pkgs, nil, nil
}

// resolveArtifact determines the artifact of the jar itself when pom.properties is absent,
// trying MANIFEST.MF, then Maven Central by SHA-1, then a heuristic search by file name.
func (p *Parser) resolveArtifact(r xio.ReadSeekerAt, m manifest, fileProps Properties) (ftypes.Package, bool, error) {
	fileName := filepath.Base(fileProps.FilePath)

	manifestProps := m.properties(fileProps.FilePath)
	if p.offline {
		// In offline mode, we will not check if the artifact information is correct.
		if !manifestProps.Valid() {
			p.logger.Debug("Unable to identify POM in offline mode", log.String("file", fileName))
			return ftypes.Package{}, false, nil
		}
		return manifestProps.Package(), true, nil
	}

	if manifestProps.Valid() {
		// Even if MANIFEST.MF is found, the groupId and artifactId might not be valid.
		// We have to make sure that the artifact exists actually.
		if ok, _ := p.client.Exists(manifestProps.GroupID, manifestProps.ArtifactID, manifestProps.Version); ok {
			// If groupId and artifactId are valid, they will be returned.
			return manifestProps.Package(), true, nil
		}
	}

	// If groupId and artifactId are not found, call Maven Central's search API with SHA-1 digest.
	pkg, err := p.searchBySHA1(r, fileProps.FilePath)
	if err == nil {
		return pkg, true, nil
	} else if !errors.Is(err, ArtifactNotFoundErr) {
		return ftypes.Package{}, false, xerrors.Errorf("failed to search by SHA1: %w", err)
	}

	p.logger.Debug("No such POM in the central repositories", log.String("file", fileName))

	// Return when artifactId or version from the file name are empty
	if fileProps.ArtifactID == "" || fileProps.Version == "" {
		return ftypes.Package{}, false, nil
	}

	// Try to search groupId by artifactId via sonatype API
	// When some artifacts have the same groupIds, it might result in false detection.
	fileProps.GroupID, err = p.client.SearchByArtifactID(fileProps.ArtifactID, fileProps.Version)
	if err == nil {
		p.logger.Debug("POM was determined in a heuristic way", log.String("file", fileName),
			log.String("artifact", fileProps.String()))
		return fileProps.Package(), true, nil
	} else if !errors.Is(err, ArtifactNotFoundErr) {
		return ftypes.Package{}, false, xerrors.Errorf("failed to search by artifact id: %w", err)
	}

	return ftypes.Package{}, false, nil
}

// fillArchiveDigest sets the SHA-1 digest of the archive (r) on every package
// that does not have a digest yet. The digest is calculated lazily, so the
// archive is not read when all packages already carry their own digest.
//
// Packages that have no file of their own — e.g. dependencies flattened into a
// shaded/uber JAR, which only leave a bundled pom.properties behind — all share
// this archive's digest. That is consistent with their FilePath, which is also
// the enclosing archive, so the digest stays aligned with the file it refers to.
func fillArchiveDigest(pkgs []ftypes.Package, r xio.ReadSeekerAt) error {
	var d digest.Digest
	for i := range pkgs {
		if pkgs[i].HasDigestFrom(digest.SourceJavaArchive) {
			continue
		}
		// Compute the archive digest at most once and reuse it afterwards.
		// An empty d means it has not been calculated yet.
		if d == "" {
			if _, err := r.Seek(0, io.SeekStart); err != nil {
				return xerrors.Errorf("file seek error: %w", err)
			}
			var err error
			if d, err = digest.CalcSHA1(r); err != nil {
				return xerrors.Errorf("unable to calculate SHA-1: %w", err)
			}
		}
		pkgs[i].AddDigests(digest.NewSourcedDigest(d, digest.SourceJavaArchive))
		pkgs[i].Digest = d // TODO: Remove this backward-compatibility assignment when Package.Digest is removed.
	}
	return nil
}

func (p *Parser) traverseZip(size int64, r xio.ReadSeekerAt, fileProps Properties) (
	[]ftypes.Package, manifest, bool, *zip.File, error) {
	var pkgs []ftypes.Package
	var m manifest
	var foundPomProps bool
	var licenseFiles []*zip.File

	// Licenses declared in embedded META-INF/maven/<g>/<a>/pom.xml, keyed by "groupID:artifactID".
	// The path carries no version, so packages are matched by G:A after the loop
	// (file order in the zip is not guaranteed).
	pomLicenses := make(map[string][]string)

	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, manifest{}, false, nil, xerrors.Errorf("zip error: %w", err)
	}

	for _, fileInJar := range zr.File {
		switch {
		case filepath.Base(fileInJar.Name) == "pom.xml":
			// Collect licenses declared in the embedded META-INF/maven/<g>/<a>/pom.xml.
			groupID, artifactID, ok := embeddedPomGAV(fileInJar.Name)
			if !ok {
				break
			}
			names, err := parsePomLicenses(fileInJar)
			if err != nil {
				p.logger.Debug("Failed to parse licenses", log.String("file", fileInJar.Name), log.Err(err))
				break
			}
			if len(names) > 0 {
				pomLicenses[packageName(groupID, artifactID)] = names
			}
		case isJarLicenseFile(fileInJar.Name):
			licenseFiles = append(licenseFiles, fileInJar)
		case filepath.Base(fileInJar.Name) == "pom.properties":
			props, err := parsePomProperties(fileInJar, fileProps.FilePath)
			if err != nil {
				return nil, manifest{}, false, nil, xerrors.Errorf("failed to parse %s: %w", fileInJar.Name, err)
			}
			// Validation of props to avoid getting packages with empty Name/Version
			if props.Valid() {
				pkgs = append(pkgs, props.Package())

				// Check if the pom.properties is for the original JAR/WAR/EAR
				if fileProps.ArtifactID == props.ArtifactID && fileProps.Version == props.Version {
					foundPomProps = true
				}
			}
		case strings.EqualFold(fileInJar.Name, manifestPath):
			// Only META-INF/MANIFEST.MF describes the jar. Other MANIFEST.MF entries, such as
			// META-INF/versions/9/OSGI-INF/MANIFEST.MF in a multi-release jar, must not override it.
			m, err = parseManifest(fileInJar)
			if err != nil {
				return nil, manifest{}, false, nil, xerrors.Errorf("failed to parse MANIFEST.MF: %w", err)
			}
		case isArtifact(fileInJar.Name):
			innerPkgs, _, err := p.parseInnerJar(fileInJar, fileProps.FilePath) // TODO process inner deps
			if err != nil {
				p.logger.Debug("Failed to parse", log.String("file", fileInJar.Name), log.Err(err))
				continue
			}
			pkgs = append(pkgs, innerPkgs...)
		}
	}

	// Attach licenses from embedded pom.xml, matched by "groupID:artifactID".
	attachPomLicenses(pkgs, pomLicenses)

	var licenseFile *zip.File
	if len(licenseFiles) == 1 {
		licenseFile = licenseFiles[0]
	}

	return pkgs, m, foundPomProps, licenseFile, nil
}

// attachPomLicenses attaches licenses declared in embedded pom.xml files to packages,
// matched by "groupID:artifactID". Packages that already have a license (e.g. set by a
// nested jar from its own pom.xml) are left untouched.
func attachPomLicenses(pkgs []ftypes.Package, pomLicenses map[string][]string) {
	for i := range pkgs {
		pkg := &pkgs[i]
		if len(pkg.Licenses) > 0 {
			continue
		}
		if names, ok := pomLicenses[pkg.Name]; ok {
			pkg.Licenses = names
		}
	}
}

// attachManifestLicenses attaches license names declared in MANIFEST.MF (Jenkins
// Plugin-License-Name and OSGi Bundle-License) to the jar's own package when a
// single unambiguous package belongs to this jar.
func attachManifestLicenses(pkgs []ftypes.Package, filePath string, licenses []string) {
	if len(licenses) == 0 {
		return
	}

	pkg := ownJarPackage(pkgs, filePath)
	if pkg == nil {
		return
	}

	pkg.Licenses = licenses
}

// ownJarPackage returns the single package that belongs to filePath and still
// needs a license, or nil when there is none, the owner already has a license,
// or the owner is ambiguous.
func ownJarPackage(pkgs []ftypes.Package, filePath string) *ftypes.Package {
	var pkg *ftypes.Package

	for i := range pkgs {
		if pkgs[i].FilePath != filePath {
			continue
		}
		if pkg != nil {
			return nil // more than one package belongs to this jar
		}
		pkg = &pkgs[i]
	}

	if pkg == nil || len(pkg.Licenses) > 0 {
		return nil
	}
	return pkg
}

// attachFileLicenses classifies the LICENSE file packed in a jar and attaches it to the
// jar's own package, but only when the owner is unambiguous: a single LICENSE file, a
// single package belonging to this jar, and no license from its pom.xml / manifest yet.
func (p *Parser) attachFileLicenses(pkgs []ftypes.Package, filePath string, licenseFile *zip.File) {
	if licenseFile == nil {
		return
	}

	pkg := ownJarPackage(pkgs, filePath)
	if pkg == nil {
		return
	}

	names, err := p.classifyPackedLicense(licenseFile)
	if err != nil {
		p.logger.Debug("Failed to classify license file", log.FilePath(licenseFile.Name), log.Err(err))
		return
	}
	if len(names) > 0 {
		pkg.Licenses = names
	}
}

func (p *Parser) parseInnerJar(zf *zip.File, rootPath string) ([]ftypes.Package, []ftypes.Dependency, error) {
	fr, err := zf.Open()
	if err != nil {
		return nil, nil, xerrors.Errorf("unable to open %s: %w", zf.Name, err)
	}

	f, err := xos.CreateTemp("", "jar-inner-")
	if err != nil {
		return nil, nil, xerrors.Errorf("unable to create a temp file: %w", err)
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()

	// Copy the file content to the temp file
	if n, err := io.CopyN(f, fr, int64(zf.UncompressedSize64)); err != nil {
		return nil, nil, xerrors.Errorf("file copy error: %w", err)
	} else if n != int64(zf.UncompressedSize64) {
		return nil, nil, xerrors.Errorf("file copy size error: %w", err)
	}

	// build full path to inner jar
	fullPath := path.Join(rootPath, zf.Name) // nolint:gosec
	if !strings.HasPrefix(fullPath, path.Clean(rootPath)) {
		return nil, nil, nil // zip slip
	}

	// Parse jar/war/ear recursively
	innerPkgs, innerDeps, err := p.parseArtifact(fullPath, int64(zf.UncompressedSize64), f)
	if err != nil {
		return nil, nil, xerrors.Errorf("failed to parse %s: %w", zf.Name, err)
	}

	return innerPkgs, innerDeps, nil
}

func (p *Parser) searchBySHA1(r io.ReadSeeker, filePath string) (ftypes.Package, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return ftypes.Package{}, xerrors.Errorf("file seek error: %w", err)
	}
	d, err := digest.CalcSHA1(r)
	if err != nil {
		return ftypes.Package{}, xerrors.Errorf("unable to calculate SHA-1: %w", err)
	}

	prop, err := p.client.SearchBySHA1(d.Encoded())
	if err != nil {
		return ftypes.Package{}, err
	}
	prop.FilePath = filePath

	pkg := prop.Package()
	// searchBySHA1 has already calculated the archive's SHA-1, so stamp it on the
	// resolved package to avoid recalculating it in fillArchiveDigest.
	if p.checksum {
		pkg.AddDigests(digest.NewSourcedDigest(d, digest.SourceJavaArchive))
		pkg.Digest = d // TODO: Remove this backward-compatibility assignment when Package.Digest is removed.
	}
	return pkg, nil
}

func isArtifact(name string) bool {
	ext := filepath.Ext(name)
	if ext == ".jar" || ext == ".ear" || ext == ".war" {
		return true
	}
	return false
}

func parseFileName(filePath string) Properties {
	fileName := filepath.Base(filePath)
	packageVersion := jarFileRegEx.FindStringSubmatch(fileName)
	if len(packageVersion) != 3 {
		return Properties{FilePath: filePath}
	}

	return Properties{
		ArtifactID: packageVersion[1],
		Version:    packageVersion[2],
		FilePath:   filePath,
	}
}

func parsePomProperties(f *zip.File, filePath string) (Properties, error) {
	file, err := f.Open()
	if err != nil {
		return Properties{}, xerrors.Errorf("unable to open pom.properties: %w", err)
	}
	defer file.Close()

	p := Properties{
		FilePath: filePath,
	}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "groupId="):
			p.GroupID = strings.TrimPrefix(line, "groupId=")
		case strings.HasPrefix(line, "artifactId="):
			p.ArtifactID = strings.TrimPrefix(line, "artifactId=")
		case strings.HasPrefix(line, "version="):
			p.Version = strings.TrimPrefix(line, "version=")
		}
	}

	if err = scanner.Err(); err != nil {
		return Properties{}, xerrors.Errorf("scan error: %w", err)
	}
	return p, nil
}

// pomLicenses is the <licenses> element of an embedded pom.xml: only the license name and URL are needed.
type pomLicenses struct {
	License []struct {
		Name string `xml:"name"`
		URL  string `xml:"url"`
	} `xml:"license"`
}

// names returns the license values of l, skipping licenses that resolve to an empty value.
func (l pomLicenses) names() []string {
	var names []string
	for _, lic := range l.License {
		if name := pomLicenseName(lic.Name, lic.URL); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// embeddedPomGAV extracts groupId and artifactId from a path of the form
// META-INF/maven/<groupId>/<artifactId>/pom.xml. The version is not part of the path.
// ok is false when the path is not a Maven descriptor pom.xml.
func embeddedPomGAV(name string) (groupID, artifactID string, ok bool) {
	rel, found := strings.CutPrefix(name, "META-INF/maven/")
	if !found {
		return "", "", false
	}
	rel, found = strings.CutSuffix(rel, "/pom.xml")
	if !found {
		return "", "", false
	}
	groupID, artifactID, found = strings.Cut(rel, "/")
	if !found || groupID == "" || artifactID == "" {
		return "", "", false
	}
	return groupID, artifactID, true
}

// parsePomLicenses returns the raw <license><name> values from an embedded pom.xml.
func parsePomLicenses(f *zip.File) ([]string, error) {
	file, err := f.Open()
	if err != nil {
		return nil, xerrors.Errorf("unable to open %s: %w", f.Name, err)
	}
	defer file.Close()

	return decodePomLicenses(xio.MaxBytesReader(file, maxPomSize))
}

// decodePomLicenses decodes the <licenses> child of the root element of a pom.xml
// and returns the license values.
// The <name> is kept as-is (normalization happens downstream); when it is empty,
// the <url> is used as a fallback but only if it resolves to an SPDX license ID.
func decodePomLicenses(r io.Reader) ([]string, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, xerrors.Errorf("read error: %w", err)
	}
	// A start tag is "<" and the element name, which may carry a namespace
	// prefix, so a pom with neither "<licenses" nor ":licenses" has no
	// <licenses> element.
	if !bytes.Contains(b, []byte("<licenses")) && !bytes.Contains(b, []byte(":licenses")) {
		return nil, nil
	}

	// Walk the tokens instead of decoding the pom into a struct: Decode would
	// read the root element to its end, while the licenses usually come early
	// in the file, so stop right after the <licenses> element.
	decoder := xml.NewDecoder(bytes.NewReader(b))
	decoder.CharsetReader = charset.NewReaderLabel

	// Skip the prolog (XML declaration, comments) up to the root element.
	for {
		tok, err := decoder.Token()
		if err != nil {
			return nil, xerrors.Errorf("xml decode error: %w", err)
		}
		if _, ok := tok.(xml.StartElement); ok {
			break
		}
	}

	// Walk the children of the root element until <licenses>.
	for {
		tok, err := decoder.Token()
		if err != nil {
			return nil, xerrors.Errorf("xml decode error: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local != "licenses" {
				// Skip the whole child, including any nested <licenses>.
				if err := decoder.Skip(); err != nil {
					return nil, xerrors.Errorf("xml decode error: %w", err)
				}
				continue
			}
			var licenses pomLicenses
			if err := decoder.DecodeElement(&licenses, &t); err != nil {
				return nil, xerrors.Errorf("xml decode error: %w", err)
			}
			return licenses.names(), nil
		case xml.EndElement:
			// The root element ends without a <licenses> child.
			return nil, nil
		}
	}
}

// pomLicenseName resolves a single pom <license> to a license value: the <name>
// if present, otherwise the <url> mapped to its SPDX ID via the seeAlso index.
// An unresolved URL returns "" so the caller can fall back to another source
// (e.g. a packed LICENSE file).
func pomLicenseName(name, url string) string {
	if name = strings.TrimSpace(name); name != "" {
		return name
	}
	if id, ok := licensing.SPDXLicenseIDByURL(url); ok {
		return id
	}
	return ""
}

// isJarLicenseFile reports whether a zip entry is a license file eligible for
// classification: located at the jar root or directly under META-INF/ (not in a subdirectory),
// with a base name whose stem is license/licence/copyright (e.g. LICENSE, LICENSE.txt).
// Vendored licenses use prefixed names (e.g. FastDoubleParser-LICENSE) or nested
// paths, so they are intentionally excluded.
func isJarLicenseFile(name string) bool {
	dir := path.Dir(name)
	if dir != "." && dir != "META-INF" {
		return false
	}
	base := path.Base(name)
	if isArtifact(base) {
		return false // e.g. license.jar is a nested archive, not a license file
	}
	stem := strings.TrimSuffix(base, path.Ext(base))
	return licensing.LicenseFileNames.Contains(stem)
}

// classifyPackedLicense classifies a LICENSE file packed in a jar and returns the
// detected license names.
func (p *Parser) classifyPackedLicense(f *zip.File) ([]string, error) {
	file, err := f.Open()
	if err != nil {
		return nil, xerrors.Errorf("unable to open %s: %w", f.Name, err)
	}
	defer file.Close()

	lf, err := licensing.Classify(f.Name, file, p.licenseConfidenceLevel)
	if err != nil {
		return nil, xerrors.Errorf("license classification error: %w", err)
	}
	if lf == nil {
		return nil, nil
	}
	return lf.Findings.Names(), nil
}

type manifest struct {
	implementationVersion  string
	implementationTitle    string
	implementationVendor   string
	implementationVendorId string
	specificationTitle     string
	specificationVersion   string
	specificationVendor    string
	bundleName             string
	bundleVersion          string
	bundleSymbolicName     string
	bundleLicense          string
	pluginLicenseNames     []string
}

func parseManifest(f *zip.File) (manifest, error) {
	file, err := f.Open()
	if err != nil {
		return manifest{}, xerrors.Errorf("unable to open MANIFEST.MF: %w", err)
	}
	defer file.Close()

	return parseManifestMainSection(xio.MaxBytesReader(file, maxManifestSize))
}

// scanManifestLines is a bufio.SplitFunc that splits on the newline sequences the JAR manifest grammar allows:
// CRLF, LF and a lone CR. bufio.ScanLines handles only the first two.
// cf. https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#name-value-pairs-and-sections
func scanManifestLines(data []byte, atEOF bool) (advance int, token []byte, err error) {
	if atEOF && len(data) == 0 {
		return 0, nil, nil
	}
	for i, b := range data {
		switch b {
		case '\n':
			return i + 1, data[:i], nil
		case '\r':
			// The CR may be the first half of a CRLF, so wait for the next byte before deciding.
			if i+1 == len(data) && !atEOF {
				return 0, nil, nil
			}
			advance = i + 1
			if i+1 < len(data) && data[i+1] == '\n' {
				advance++
			}
			return advance, data[:i], nil
		}
	}
	if atEOF {
		return len(data), data, nil
	}
	// Request more data.
	return 0, nil, nil
}

// parseManifestMainSection reads the main section of a MANIFEST.MF, which is the one describing the archive itself.
// It ends at the first empty line; the individual sections that may follow describe packages or files inside the archive,
// so their attributes must not be used as archive-level artifact properties.
// cf. https://docs.oracle.com/en/java/javase/21/docs/specs/jar/jar.html#jar-manifest
func parseManifestMainSection(r io.Reader) (manifest, error) {
	var m manifest
	scanner := bufio.NewScanner(r)
	scanner.Split(scanManifestLines)

	// MANIFEST.MF folds a long value onto continuation lines starting with a single space.
	// Unfolding rejoins them without inserting anything, as java.util.jar.Manifest does, so an attribute
	// is complete only once the following line turns out not to be a continuation of it.
	// cf. https://github.com/openjdk/jdk/blob/ab116d00a88046d662210539b4bc12db3a364c86/src/java.base/share/classes/java/util/jar/Attributes.java#L392-L393
	var attr strings.Builder
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			break
		}
		if continued, ok := strings.CutPrefix(line, " "); ok {
			attr.WriteString(continued)
			continue
		}
		m.addAttribute(attr.String())
		attr.Reset()
		attr.WriteString(line)
	}
	m.addAttribute(attr.String())

	if err := scanner.Err(); err != nil {
		return manifest{}, xerrors.Errorf("scan error: %w", err)
	}
	return m, nil
}

// addAttribute records one unfolded attribute line of the main section.
func (m *manifest) addAttribute(line string) {
	// Per the manifest grammar a value always starts with a single space
	// ("value: SPACE *otherchar newline *continuation"), so splitting on the
	// first ":" and trimming gives the value directly. Skip lines with no
	// value at all and variables, e.g. Bundle-Name: %bundleName.
	key, value, ok := strings.Cut(line, ":")
	value = strings.TrimSpace(value)
	if !ok || value == "" || strings.HasPrefix(value, "%") {
		return
	}

	// It is not determined which fields are present in each application.
	// In some cases, none of them are included, in which case they cannot be detected.
	switch key {
	case "Implementation-Version":
		m.implementationVersion = value
	case "Implementation-Title":
		m.implementationTitle = value
	case "Implementation-Vendor":
		m.implementationVendor = value
	case "Implementation-Vendor-Id":
		m.implementationVendorId = value
	case "Specification-Version":
		m.specificationVersion = value
	case "Specification-Title":
		m.specificationTitle = value
	case "Specification-Vendor":
		m.specificationVendor = value
	case "Bundle-Version":
		m.bundleVersion = value
	case "Bundle-Name":
		m.bundleName = value
	case "Bundle-SymbolicName":
		m.bundleSymbolicName = value
	case "Bundle-License":
		m.bundleLicense = value
	default:
		// Jenkins plugins declare one or more licenses as Plugin-License-Name,
		// Plugin-License-Name-1, Plugin-License-Name-2, etc.
		if key == "Plugin-License-Name" || strings.HasPrefix(key, "Plugin-License-Name-") {
			m.pluginLicenseNames = append(m.pluginLicenseNames, value)
		}
	}
}

// parseBundleLicense resolves the OSGi Bundle-License header to SPDX license IDs.
// The header is a comma-separated list of "license-identifier;attr=value" entries.
// The identifier is an SPDX ID or the canonical URL of the license, and the optional link attribute points to the license text.
// Entries that resolve to neither (free text, "<<EXTERNAL>>") are skipped.
// https://docs.osgi.org/specification/osgi.core/8.0.0/framework.module.html#framework.module-bundle-license
func parseBundleLicense(header string) []string {
	var names []string
	for _, entry := range splitUnquoted(header, ',') {
		name, link := parseBundleLicenseEntry(entry)
		if id, ok := resolveBundleLicense(name, link); ok {
			names = append(names, id)
		}
	}
	return names
}

func resolveBundleLicense(name, link string) (string, bool) {
	// The name may be an SPDX license ID.
	if id, ok := expression.SPDXLicenseID(name); ok {
		return id, true
	}
	// Otherwise the name itself or the link attribute may be a license URL.
	for _, u := range []string{name, link} {
		if u == "" {
			continue
		}
		if id, ok := licensing.SPDXLicenseIDByURL(u); ok {
			return id, true
		}
	}
	return "", false
}

// parseBundleLicenseEntry splits one Bundle-License entry into its license name
// and the value of its optional ;link attribute. Surrounding spaces and double
// quotes are trimmed from both.
func parseBundleLicenseEntry(entry string) (name, link string) {
	fields := splitUnquoted(entry, ';')
	name = strings.Trim(fields[0], ` "`)
	for _, attr := range fields[1:] {
		if k, v, ok := strings.Cut(attr, "="); ok && strings.TrimSpace(k) == "link" {
			link = strings.Trim(v, ` "`)
		}
	}
	return name, link
}

// splitUnquoted splits s on sep, ignoring separators inside a double-quoted value.
// Attribute values in a manifest header are quoted strings, so a description such as "Apache License, Version 2.0" is a single value rather than two entries.
// Inside such a value a backslash escapes the next character, which is how a quoted string carries a quote of its own.
func splitUnquoted(s string, sep byte) []string {
	var fields []string
	var quoted bool
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case sep:
			if !quoted {
				fields = append(fields, s[start:i])
				start = i + 1
			}
		}
	}
	return append(fields, s[start:])
}

// licenseNames returns the license names declared in the manifest: the Jenkins
// Plugin-License-Name attributes if present, otherwise the OSGi Bundle-License
// entries resolved to SPDX IDs.
func (m *manifest) licenseNames() []string {
	if len(m.pluginLicenseNames) > 0 {
		return m.pluginLicenseNames
	}
	return parseBundleLicense(m.bundleLicense)
}

func (m *manifest) properties(filePath string) Properties {
	groupID, err := m.determineGroupID()
	if err != nil {
		return Properties{}
	}

	artifactID, err := m.determineArtifactID()
	if err != nil {
		return Properties{}
	}

	version, err := m.determineVersion()
	if err != nil {
		return Properties{}
	}

	return Properties{
		GroupID:    groupID,
		ArtifactID: artifactID,
		Version:    version,
		FilePath:   filePath,
	}
}

func (m *manifest) determineGroupID() (string, error) {
	var groupID string
	switch {
	case m.implementationVendorId != "":
		groupID = m.implementationVendorId
	case m.bundleSymbolicName != "":
		groupID = m.bundleSymbolicName

		// e.g. "com.fasterxml.jackson.core.jackson-databind" => "com.fasterxml.jackson.core"
		if prefix, _, found := strings.CutLast(m.bundleSymbolicName, "."); found {
			groupID = prefix
		}
	case m.implementationVendor != "":
		groupID = m.implementationVendor
	case m.specificationVendor != "":
		groupID = m.specificationVendor
	default:
		return "", xerrors.New("no groupID found")
	}
	return groupID, nil
}

func (m *manifest) determineArtifactID() (string, error) {
	var artifactID string
	switch {
	case m.implementationTitle != "":
		artifactID = m.implementationTitle
	case m.specificationTitle != "":
		artifactID = m.specificationTitle
	case m.bundleName != "":
		artifactID = m.bundleName
	default:
		return "", xerrors.New("no artifactID found")
	}
	return artifactID, nil
}

func (m *manifest) determineVersion() (string, error) {
	var version string
	switch {
	case m.implementationVersion != "":
		version = m.implementationVersion
	case m.specificationVersion != "":
		version = m.specificationVersion
	case m.bundleVersion != "":
		version = m.bundleVersion
	default:
		return "", xerrors.New("no version found")
	}
	return version, nil
}

func removePackageDuplicates(pkgs []ftypes.Package) []ftypes.Package {
	// name::filePath => versions
	var uniq = make(map[string][]mavenversion.Version)
	var uniqPkgs []ftypes.Package
	for _, pkg := range pkgs {
		uniqID := pkg.Name + "::" + pkg.FilePath
		// err is always nil
		// cf. https://github.com/masahiro331/go-mvn-version/blob/d3157d602a08806ad94464c443e0cef1370694a1/version.go#L20-L25
		pkgVer, _ := mavenversion.NewVersion(pkg.Version)
		savedVers, ok := uniq[uniqID]
		if !ok || !slices.ContainsFunc(savedVers, func(v mavenversion.Version) bool {
			// There are times when patch `0` is omitted.
			// So we can't compare versions just as strings
			// for example `2.17.0` and `2.17` must be equal
			return v.Equal(pkgVer)
		}) {
			uniq[uniqID] = append(uniq[uniqID], pkgVer)
			uniqPkgs = append(uniqPkgs, pkg)
		}
	}
	return uniqPkgs
}
