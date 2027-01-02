# Cryptographic Asset Scanning

!!! warning "EXPERIMENTAL"
    This feature might change without preserving backwards compatibility.

Trivy inventories the cryptographic material it finds in a container image and reports it as a CBOM (Cryptography Bill of Materials). The CBOM lists the certificates and keys themselves and the algorithms they use. The result is part of the CycloneDX report, next to the software components. In JSON and table output Trivy also reports [weak assets](#findings) found by built-in checks.

The scanner is off by default. Enable it with `--scanners crypto` together with `--format cyclonedx`, `--format json` or `--format table`.

```shell
$ trivy image --scanners crypto --format cyclonedx --output result.cdx.json myimage:1.0.0
```

Trivy rejects `--scanners crypto` with other report formats.

## What is scanned

Files are selected by extension: `.pem`, `.der`, `.crt`, `.cer`, `.key`. The encoding comes from the content, since these extensions carry both PEM and DER.

Keystores are selected by the `.p12`, `.pfx`, `.jks` and `.keystore` extensions and by the exact file name `cacerts` of the Java trust store. The keystore format comes from the content, because keytool writes PKCS#12 by default since JDK 9, also to `.jks` files.

| Material | Formats |
| --- | --- |
| X.509 certificates | PEM (including OpenSSL `TRUSTED CERTIFICATE`), DER, PKCS#12 and JKS keystores |
| Private keys | PKCS#1, PKCS#8, SEC1, in PEM or DER, or in PKCS#12 keystores |
| Public keys | PKIX, in PEM or DER |
| Encrypted private keys | PKCS#8 in PEM or DER, legacy encrypted PEM, or in PKCS#12 and JKS keystores |

A single file may hold many objects. A certificate chain, a CA bundle of several hundred certificates, or a certificate stored next to its key are all read block by block, and an entry Trivy cannot read is skipped without discarding the rest of the file.

## What is reported

The report lists three kinds of assets, which are certificates, keys and algorithms. A certificate adds four assets linked to each other. These are the certificate, the key it carries, the algorithm of that key and the algorithm it was signed with. A key is linked to its algorithm, and a private key also to its public key.

A private key is reported with its size and algorithm, but the report never carries key values. Trivy does not decrypt an encrypted key, so the report records only its format and a digest.

Trivy describes a public key it cannot decode by the algorithm OID. The OID fixes the size of Ed448, X25519, X448, ML-KEM and SLH-DSA keys. For an RSA-PSS key Trivy reads the size from the modulus.

Trivy names an algorithm it does not recognize by its OID.

An asset is identified by its content. For a certificate this is the SHA-256 of the DER, for a key the SHA-256 of the `SubjectPublicKeyInfo`, and for an algorithm the OID with its parameters. In CycloneDX output the same asset found in several files and layers is reported once, with a list of the places it was found, and each place states the file path and the layer. In JSON output `CryptoAssets` has one entry per place.

The parameters of an algorithm are the key size for RSA and RSA-PSS keys and the curve for EC. For DSA they are the two bit lengths that name a parameter set in FIPS 186: L, the length of the prime `p`, and N, the length of the prime `q`. So DSA keys of (2048, 224) and (2048, 256) belong to different algorithms, although both are named `DSA-2048` after the CycloneDX naming pattern. Other algorithms are identified by the OID alone.

RSA-PSS uses one OID with every hash, so its signatures and keys also take parameters from their `RSASSA-PSS-params`. These are the hash, the hash of MGF1 and the salt length in bytes. A signature must state them. A key may state them to restrict the signatures it makes, and then the salt length is the smallest one allowed. The name follows the CycloneDX pattern `RSA-PSS[-{hashAlgorithm}][-{maskGenAlgorithm}][-{saltLength}][-{keyLength}]`, such as `RSA-PSS-SHA-256-MGF1-SHA-256-32` for a signature and `RSA-PSS-SHA-256-MGF1-SHA-256-32-2048` for a key. The hash of MGF1 is always named, even when it is the same as the hash of the message. Parameters that Trivy cannot read, such as a hash outside the SHA-1, SHA-2 and SHA-3 families, are left out. Such a signature is named `RSA-PSS`, and such a key `RSA-PSS-2048`, the same as a key without parameters.

### Security levels

Trivy estimates two nominal security levels for the algorithms it recognizes. The classical security level is the strength in bits against classical attacks. The NIST quantum security level is the NIST post-quantum security category from 1 to 5, or 0 for an algorithm that meets none of the categories.

The levels are estimates for an algorithm and its parameters, taken from NIST and IETF publications. They are not a guarantee about an implementation, nor a statement that any policy approves the algorithm.

| Algorithm | Classical security level (bits) | NIST quantum security level |
| --- | --- | --- |
| RSA and RSA-PSS, key size 1024 / 2048 / 3072 / 4096 / 6144 / 8192 bits | 80 / 112 / 128 / 152 / 176 / 200 | 0 |
| EC, curve P-192 / P-224 / P-256 / P-384 / P-521 | 80 / 112 / 128 / 192 / 256 | 0 |
| DSA, (L, N) of (1024, 160) / (2048, 224) / (2048, 256) / (3072, 256) | 80 / 112 / 112 / 128 | 0 |
| Ed25519 / Ed448 | 128 / 224 | 0 |
| X25519 / X448 | 128 / 224 | 0 |
| ML-DSA-44 / ML-DSA-65 / ML-DSA-87 | - | 2 / 3 / 5 |
| ML-KEM-512 / ML-KEM-768 / ML-KEM-1024 | - | 1 / 3 / 5 |
| SLH-DSA and HashSLH-DSA, parameter sets 128s and 128f / 192s and 192f / 256s and 256f, with SHA2 or SHAKE | - | 1 / 3 / 5 |
| RSA, RSA-PSS, ECDSA and DSA signature algorithms | - | 0 |

A dash means that the level is left out of the report.

The levels come from these publications:

- RSA with a key size of 2048 bits and above takes the approximate maximum strengths in Appendix D, Table 4 of [NIST SP 800-56B Rev. 2](https://csrc.nist.gov/pubs/sp/800/56/b/r2/final). RSA with a key size of 1024 bits takes the nominal maximum of 80 from Table 2 of [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final), whose row for a 1024-bit modulus states at most 80 bits.
- EC takes the ECC strength ranges in Table 2 of NIST SP 800-57 Part 1 Rev. 5. The curve P-192 takes the nominal maximum of 80 from the Table 2 row that states at most 80 bits.
- DSA takes the FFC entries in Table 2 of NIST SP 800-57 Part 1 Rev. 5 and the DSA strengths in Section 3 of [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final). The (1024, 160) pair takes the nominal maximum of 80 from the Table 2 row that states at most 80 bits.
- Ed25519 and Ed448 take their strengths from [RFC 8032, Section 8.5](https://datatracker.ietf.org/doc/html/rfc8032#section-8.5).
- X25519 and X448 take their strengths from [RFC 7748, Section 1](https://www.rfc-editor.org/rfc/rfc7748.html#section-1).
- ML-DSA takes its categories from [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), ML-KEM from [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) and SLH-DSA from [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). HashSLH-DSA uses the parameter sets of SLH-DSA and takes the same categories.
- RSA, EC, DSA, EdDSA, X25519 and X448 rest on integer factorization and discrete logarithms, which a sufficiently capable quantum computer breaks. Section 1.2 of FIPS 204 discusses this. They therefore meet none of the NIST categories.

A level is left out when it cannot be estimated:

- An RSA, RSA-PSS, ECDSA or DSA signature algorithm gets no classical level. The strength of such a signature is limited by the key that signed it, and that key belongs to the issuer, which the certificate does not carry. Ed25519 and Ed448 are different, because each of their OIDs fixes the curve.
- ML-DSA, ML-KEM and SLH-DSA get no classical level, because FIPS 203, FIPS 204 and FIPS 205 assign their parameter sets a NIST category but no classical strength in bits.
- An algorithm whose parameters are not in the table, such as RSA with a key size of 2047 bits or a DSA pair that FIPS 186 does not define, gets no classical level, but still gets a NIST quantum security level of 0.
- An algorithm that Trivy does not recognize gets neither level. An encrypted private key has no algorithm in the report at all, because its algorithm stays inside the ciphertext.

### CycloneDX

Every asset becomes a `cryptographic-asset` component with `cryptoProperties`, and the links between assets are stored in `relatedCryptographicAssets`. Each place an asset was found is an entry in `evidence.occurrences`. The path is stored in `location`, and the layer in `additionalContext` as `aquasecurity:trivy:LayerDiffID=<diff ID>`.

The parameters of an algorithm are stored in `algorithmProperties`. The key size goes to `parameterSetIdentifier`, and for DSA it is the pair `<L>-<N>`, such as `2048-256`, which tells apart two components named `DSA-2048`. The curve goes to `ellipticCurve`. The RSA-PSS parameters have no field in `algorithmProperties`, so they are seen only in the name and the `bom-ref`. The security levels go to `classicalSecurityLevel` and `nistQuantumSecurityLevel`, and a level that is not estimated is left out.

```json
{
  "bom-ref": "crypto:certificate:sha256:ab12…",
  "type": "cryptographic-asset",
  "name": "example.com",
  "evidence": {
    "occurrences": [
      {
        "location": "etc/ssl/certs/server.crt",
        "additionalContext": "aquasecurity:trivy:LayerDiffID=sha256:9f3e…"
      }
    ]
  },
  "cryptoProperties": {
    "assetType": "certificate",
    "certificateProperties": {
      "serialNumber": "1a2b",
      "subjectName": "CN=example.com",
      "issuerName": "CN=Example CA",
      "notValidBefore": "2024-01-01T00:00:00+00:00",
      "notValidAfter": "2025-01-01T00:00:00+00:00",
      "certificateFormat": "X.509",
      "fingerprint": { "alg": "SHA-256", "content": "ab12…" },
      "relatedCryptographicAssets": [
        { "type": "algorithm", "ref": "crypto:algorithm:oid:1.2.840.113549.1.1.11" },
        { "type": "publicKey", "ref": "crypto:key:public:spki-sha256:cd34…" }
      ]
    }
  }
}
```

## Findings

Trivy runs built-in checks to find weak cryptographic assets and reports the findings in JSON and table output. Trivy does not determine whether any software uses these assets.

| Rule ID | Title | Asset | Condition | Severity |
| --- | --- | --- | --- | --- |
| `CRYPTO-0001` | SHA-1 certificate signature | certificate | the signature uses SHA-1 | MEDIUM |
| `CRYPTO-0002` | Small RSA key | key | the RSA key is shorter than 2048 bits | HIGH |
| `CRYPTO-0003` | Weak elliptic curve | algorithm | the classical security level of an EC algorithm is below 112 bits | HIGH |
| `CRYPTO-0004` | Expired certificate | certificate | `NotAfter` is before the time of the scan | MEDIUM |
| `CRYPTO-0005` | Small EC private key | key | the public point of a P-256, P-384 or P-521 key equals k*G for k from 1 to 255, so the private key can be guessed | CRITICAL |
| `CRYPTO-0006` | MD2, MD4 or MD5 certificate signature | certificate | the signature uses MD2, MD4 or MD5 | HIGH |

A key of unknown size or a curve without a security level gives no finding. Certificates in system trust stores are checked too, including old roots signed with SHA-1, MD2 or MD5.

A small RSA key or a small EC private key gets the finding on its key asset. The weak curve finding points to the algorithm asset, which is reported once per file, so several keys on one weak curve in a file give one finding.

For a certificate signed with RSA-PSS the hash comes from the RSA-PSS parameters. A certificate whose RSA-PSS parameters Trivy cannot read gives no SHA-1 finding.

Every entry of `CryptoAssets` in JSON output has an `AssetID`, and a finding refers to its asset by this ID. The ID depends on the asset identity, the file path and the format. Two scans of one image with the same Trivy version give the same IDs. `Evidence` holds the values the check was evaluated on.

```json
{
  "Target": "myimage:1.0.0",
  "Class": "crypto",
  "CryptoAssets": [
    {
      "AssetID": "8c2f0e5a91d34b76",
      "Kind": "key",
      "KeyType": "public",
      "Name": "RSA-1024 public key",
      "FilePath": "app/certs/legacy.pem",
      ...
    },
    ...
  ],
  "CryptoFindings": [
    {
      "RuleID": "CRYPTO-0002",
      "Title": "Small RSA key",
      "Severity": "HIGH",
      "AssetID": "8c2f0e5a91d34b76",
      "Evidence": {
        "KeySize": 1024
      }
    }
  ]
}
```

| Rule ID | Evidence |
| --- | --- |
| `CRYPTO-0001` | `SignatureAlgorithm`, `SignatureAlgorithmOID` |
| `CRYPTO-0002` | `KeySize` |
| `CRYPTO-0003` | `Curve`, `ClassicalSecurityLevel` |
| `CRYPTO-0004` | `NotAfter` |
| `CRYPTO-0005` | `Curve` |
| `CRYPTO-0006` | `SignatureAlgorithm`, `SignatureAlgorithmOID` |

Table output shows the findings without the inventory. Identical rows are merged and the asset name ends with their number, such as `x2`. `Total` counts every finding, and JSON output tells the assets apart.

```
example:latest (crypto)
=======================
Total: 4 (UNKNOWN: 0, LOW: 0, MEDIUM: 1, HIGH: 3, CRITICAL: 0)

┌──────────┬─────────────┬───────────────────────────────────┬──────────────────────┬─────────────────────────────────────────────┐
│ Severity │   Rule ID   │               Asset               │         File         │                   Message                   │
├──────────┼─────────────┼───────────────────────────────────┼──────────────────────┼─────────────────────────────────────────────┤
│ HIGH     │ CRYPTO-0002 │ RSA-1024 private key (PKCS#8)     │ app/certs/legacy.key │ RSA key is 1024 bits, less than 2048        │
│          │             │                                   │                      │ https://avd.aquasec.com/crypto/crypto-0002/ │
│          │             ├───────────────────────────────────┼──────────────────────┤                                             │
│          │             │ RSA-1024 public key (PKIX) x2     │ app/certs/legacy.pem │                                             │
│          │             │                                   │                      │                                             │
├──────────┼─────────────┼───────────────────────────────────┤                      ├─────────────────────────────────────────────┤
│ MEDIUM   │ CRYPTO-0004 │ CN=legacy.example.com certificate │                      │ Certificate expired on 2024-03-01           │
│          │             │                                   │                      │ https://avd.aquasec.com/crypto/crypto-0004/ │
└──────────┴─────────────┴───────────────────────────────────┴──────────────────────┴─────────────────────────────────────────────┘
```

Each format contains the findings, the assets or both, as the table shows. Findings are evaluated only for the formats that contain them, so they do not affect the exit code of CycloneDX output. `trivy convert` can write the findings of a JSON report only to JSON and table, while the assets can be converted only to JSON and CycloneDX.

| Format | Findings | Assets |
| --- | :---: | :---: |
| Table | ✓ | |
| JSON | ✓ | ✓ |
| CycloneDX | | ✓ |

`--severity` filters only the findings. `--skip-files` and `--skip-dirs` exclude the assets.

A rule ID in an [ignore file](../configuration/filtering.md#by-finding-ids) suppresses its findings, and the `crypto` section of `.trivyignore.yaml` can limit that to some file paths. The assets of suppressed findings stay in the inventory. `--ignore-policy` and `--show-suppressed` do not apply to crypto findings.

```yaml
crypto:
  - id: CRYPTO-0001
    paths:
      - "etc/ssl/certs/**"
    statement: Signatures of OS root certificates are not verified
```

## Telling system certificates from your own

Trivy inventories everything it finds and classifies nothing. A base image brings its own trust store, so a typical scan reports a few hundred public root certificates alongside your own material.

Two attributes in the report separate them. The path says whether a certificate lies in a system trust store such as `/etc/ssl/certs` or `/usr/share/ca-certificates`, and the layer says whether it came from the base image or from your build. A root CA is a CA certificate whose subject and issuer match.

## Client/server mode

The scanner also works in [client/server mode](../references/modes/client-server.md). The client extracts the cryptographic assets from the image. The server assesses their security levels and runs the checks, and it uses its own clock to decide whether a certificate has expired.

## Limitations

### Supported targets and options

- The scanner is available for `trivy image` only.
- Trivy rejects `--scanners crypto` together with [`--sbom-sources`](../target/container_image.md#discover-sbom-referencing-the-container-image), because a remote SBOM found for the image replaces the analysis of its layers.

### File selection

By default, Trivy selects files by the extensions listed under [What is scanned](#what-is-scanned) and by the exact file name `cacerts`. Files larger than 10 MiB are skipped, including files selected with `--file-patterns`.

Use [`--file-patterns`](../configuration/skipping.md#customizing-file-handling) to select a file with another name if it contains PEM or DER material or is a PKCS#12 or JKS keystore. This example scans a key named `tls-key`.

```shell
$ trivy image --scanners crypto --format cyclonedx --file-patterns "crypto:etc/app/tls-key" myimage:1.0.0
```

### Unsupported material

- Certificates embedded in application binaries, such as Node.js's built-in root certificates.
- Certificate signing requests, certificate revocation lists (CRLs), and PKCS#7 bundles.
- OpenSSH keys, JCEKS keystores, and OpenPGP keyrings.
- Certificates and keys that use explicit EC curve parameters instead of a named curve.
- ML-KEM and ML-DSA private keys that hold a bare seed or expanded key without the structure of RFC 9935 and RFC 9881, such as the `bare-seed` and `bare-priv` forms of OpenSSL.

From certificates and keys on the curve P-192, only the `EC-P-192` algorithm is extracted.

### Keystore limitations

Trivy does not decrypt PKCS#12 keystores and reads only what is stored without encryption. Private keys are usually stored this way, because keytool, OpenSSL and .NET encrypt each key separately and keep it out of the encrypted part. An encrypted key is reported without its algorithm, and a key stored in the clear, such as with `-keypbe NONE` in OpenSSL, is reported with it. The same tools encrypt certificates unless this is turned off, such as with `-J-Dkeystore.pkcs12.certProtectionAlgorithm=NONE` in keytool or `-certpbe NONE` in OpenSSL. OpenSSL encrypts them even with an empty password. The `cacerts` trust store of JDK 18 and later has no password, so all its certificates are reported.

A PKCS#12 keystore protected by a public-key signature instead of a password-based MAC is not read. Parts of a keystore encoded in BER rather than DER are skipped. Trivy reads at most 10000 bags from one keystore.

A JKS keystore stores its certificates without encryption, so Trivy reads all of them, including the `cacerts` trust store of JDK 17 and earlier. Trivy does not decrypt JKS keystores, so a private key entry gives an encrypted key and the certificates of its chain. Trivy reads at most 10000 certificates and keys from one JKS keystore.
