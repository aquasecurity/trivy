package digest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
)

// Source identifies where a digest value was acquired from, so that consumers can tell
// which bytes it covers: values with the same algorithm may cover different byte ranges.
type Source string

func (s Source) String() string {
	return string(s)
}

// Acquisition sources of the digests collected by Trivy.
const (
	// SourceUnknown is used for values whose acquisition method is not recorded anywhere,
	// such as a digest received over RPC without a source. The covered bytes cannot be
	// determined.
	SourceUnknown Source = "unknown"

	// SourceSBOM is a digest read from an SBOM document, from component.hashes in CycloneDX
	// or from the checksums in SPDX. The document may be the scanned target, a file inside the
	// scanned artifact, or an attestation fetched from a source such as Rekor.
	// It states the algorithm and the value, but not what the value covers, so the covered
	// bytes cannot be determined either.
	// Neither the values nor the sources recorded in an SBOM are verified: a source restored
	// from an SBOM is what the document claims.
	SourceSBOM Source = "sbom"

	// SourceRPMSigMD5 is the SIGMD5 tag of the RPM database. It covers the main header and
	// the payload, not the whole .rpm file.
	// https://rpm-software-management.github.io/rpm/manual/tags.html#signatures-and-digests
	SourceRPMSigMD5 Source = "rpm-sigmd5"

	// SourceDpkgAvailable is the SHA256 field of /var/lib/dpkg/available.
	// It covers the complete .deb file.
	SourceDpkgAvailable Source = "dpkg-available-sha256"

	// SourceAPKInstalledDB is the C: field of the APK installed database. It covers the
	// compressed control stream, not the whole .apk file.
	// https://wiki.alpinelinux.org/wiki/Apk_spec#Package_Checksum_Field
	SourceAPKInstalledDB Source = "apk-installed-db"

	// SourceJavaArchive is computed by Trivy over a Java archive (JAR/WAR/EAR/PAR,
	// including nested ones). It covers the complete archive.
	// Trivy computes it only for the cyclonedx, spdx, spdx-json and spdx3-json formats.
	SourceJavaArchive Source = "java-archive"

	// SourceFileContent is computed by Trivy over the metadata file it analyzed, such as
	// METADATA, PKG-INFO, gemspec, package.json or a conda meta file. It covers that file
	// rather than the distributed package: for an egg archive, for instance, it covers the
	// PKG-INFO extracted from the archive.
	// Trivy computes it only for the cyclonedx, spdx, spdx-json and spdx3-json formats.
	SourceFileContent Source = "file-content"

	// SourceGoModuleH1 is the h1 checksum of a Go module, read from go.sum or from the build
	// info of a Go binary. It is a SHA-256 over the list of the module's file names
	// and their SHA-256 hashes, so it differs from the SHA-256 of the module zip file.
	// https://go.dev/ref/mod#go-sum-files
	SourceGoModuleH1 Source = "go-module-h1"
)

// SourcedDigest is a digest value together with the source it was acquired from.
// The algorithm is part of Digest ("<algorithm>:<value>"), so it is never stored twice.
type SourcedDigest struct {
	Digest Digest `json:",omitempty"`
	// The source tells how a value was acquired, not which package it belongs to: the same
	// package can carry the same value with another source, e.g. SourceSBOM when it is read
	// from an SBOM shipped inside an image. The source is therefore left out of the hashes
	// behind PkgIdentifier.UID and the SPDX-IDs.
	Source Source `json:",omitempty" hash:"ignore"`
}

// Algorithm returns the algorithm of the digest, e.g. sha256.
func (s SourcedDigest) Algorithm() Algorithm {
	return s.Digest.Algorithm()
}

// Value returns the hex-encoded digest value without the algorithm prefix.
func (s SourcedDigest) Value() string {
	return s.Digest.Encoded()
}

// NewSourcedDigest returns the digest together with the source it was acquired from.
func NewSourcedDigest(d Digest, src Source) SourcedDigest {
	return SourcedDigest{
		Digest: d,
		Source: src,
	}
}

// ParseGoModuleH1 parses a Go module checksum ("h1:<base64>") into a SHA-256 digest
// with the SourceGoModuleH1 source. It returns false if the value is not a valid h1 checksum.
func ParseGoModuleH1(s string) (SourcedDigest, bool) {
	h, ok := strings.CutPrefix(s, "h1:")
	if !ok {
		return SourcedDigest{}, false
	}

	b, err := base64.StdEncoding.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return SourcedDigest{}, false
	}

	return NewSourcedDigest(NewDigestFromString(SHA256, hex.EncodeToString(b)), SourceGoModuleH1), true
}
