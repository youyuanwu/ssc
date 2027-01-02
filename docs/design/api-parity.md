# API parity and implementation checklist

[Design index](README.md) | [Interoperability tests](interop.md) | [OpenSF adapter](opensf.md)

This matrix tracks the certificate-centric subset of
[.NET X509Certificates](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates?view=net-11.0)
and related OpenSF operations. It maps behavior, not binary compatibility or
one-to-one class names. Source names refer to the [OpenSF baseline](opensf.md).

## Standalone v1 status

**The standalone feature set is complete.** Keep the public header and
module APIs in sync and frozen for v1. Prioritize correctness fixes,
provider conformance, packaging and documentation. This is a scope
decision, not a release announcement, a cross-toolchain ABI guarantee
or a claim of full .NET or OpenSF parity.

The [v1 components](../../README.md#components) cover cryptography, keys,
certificate loading and self-signing, stores, PEM and PFX interchange,
CMS, chain validation with supplied CRLs, and optional OpenSSL and
Schannel bindings with rotation and per-connection peer verification.

### Remaining validation and maintenance

| Area | Verified | Still open |
| --- | --- | --- |
| [Installed package](modules.md#one-compatible-profile-per-build-tree) | Header, module and mixed consumers passed on Windows and Linux with compatible settings. | Enforce incompatible module profiles before link. MSVC allowed a conflicting `/Zc:wchar_t-` importer to link; a runtime mismatch produced warnings before failing at link. |
| [.NET 11 comparison](interop.md#coverage) | The Windows aggregate passed with both providers. Linux passed the native suites and the selected CI comparisons. | The full Linux aggregate reports one DNS display-name discrepancy for [a BMPString CN](../../tests/bmp-name.pem). This is not a TLS hostname check. |
| [Windows key persistence](keys.md#named-windows-keys) | Disposable CurrentUser Software KSP keys and isolated identity installation have dedicated opt-in tests. | Positive LocalMachine key creation, reopening, use and cleanup still need validation. A scope-mismatch test is not a machine-key lifecycle test. |

### Outside the v1 feature set

`Planned` describes a follow-up design, not a v1 requirement. Examples
include CSR and CA issuance, general name builders and standalone SPKI
import. `Deferred` includes [CRL retrieval, caching, delta CRLs and OCSP
processing](revocation.md#retrieval-caching-and-ocsp). `Excluded` means
intentionally outside SSC, such as application authorization and transport
framing. [OpenSF adoption](opensf.md#adoption-gates) is independent of
standalone feature completion.

Change a row to `Supported` only with links to passing tests and the
tested providers. Split a row if provider support differs.

## Intentional differences

These are contracts to preserve, not missing features. The comparisons below
use [.NET 11](interop.md) and the [OpenSF baseline](opensf.md).

| Area | SSC contract | Compatibility consequence |
| --- | --- | --- |
| [Single certificate vs. bundle](encoding.md#public-collections) | Require one certificate for `load` and `load_file`. Reject trailing objects and negative serials. | Windows .NET can accept the first of multiple PEM certificates and some negative serials. Use a collection for multiple certificates; never silently select one. |
| [Certificate identity](stores.md#standalone-collections) | Compare complete DER within one provider. Collections allow duplicates and remove the first exact match. | .NET `X509Certificate.Equals` uses issuer and serial. Distinct encodings sharing those fields must not remove or replace one another in SSC. |
| [Store mutations](stores.md#persistent-store-rules) | Memory stores reject duplicate DER and report missing removals. Windows system writes require opt-in, target `My` only and reject key-bearing adds. | .NET's Windows store can replace an existing entry, inherit properties and ignore absent removals. SSC never implicitly persists or discards a key. |
| [Search](stores.md#search-is-not-selection) | Match encoded DNs, any entire CN, literal DNS SANs and unsigned serial bytes. An undecodable subject does not match a CN query. No implicit trust check. | .NET subject searches can match substrings and serial strings can be interpreted as decimal or hex. OpenSF Linux reads one CN even if multiple are present. Display names are not selectors. |
| [Thumbprints](identity.md#identifiers) | Match the entire digest. SHA-1 has a dedicated legacy lookup, separate from SHA-2. | Like .NET 11 `FindByThumbprint`, reject malformed hex but return zero matches for a well-formed digest of the wrong length. |
| [Directory discovery](stores.md#directory-stores) | Scan one level in lexical order, read all public certificates per file, and report candidate failures. | OpenSF Linux searches recursively, reads the first PEM certificate per file, skips failed loads and orders matches by decreasing expiry. Preserve legacy selection and secondary fallback in the adapter. |
| [Key access](keys.md#attaching-an-existing-key) | Return `key_not_found` for an absent key. Keep keys provider-bound and reject mixed-provider association. | .NET typed getters can return null. A detected association is not proof of access. Transfer public DER explicitly; never transfer private material automatically. |
| [Private PEM selection](encoding.md#unencrypted-private-keys) | Key-only import requires one key. `load_combined_pem` requires exactly one certificate and one key. | .NET `ImportFromPem` can ignore certificate blocks and rejects multiple applicable keys. `CreateFromPem` can select the first applicable key. SSC rejects ambiguity instead. |
| [PEM identity files](x509.md#loading) | One combined file or two separate files. Accept a UTF-8 BOM but no surrounding non-whitespace text or UTF-16 input. | .NET's file loaders accept UTF-16 with a BOM and can skip surrounding text. Both support specifying the same combined file twice. |
| [Private DER input](encoding.md#unencrypted-private-keys) | Require the specified format and complete DER, including the PKCS#8 payload. Accept RSA-2048/3072/4096 and named P-256. | .NET importers can read the first BER value and report `bytesRead`, and support additional sizes and curves. Native decoder format hints alone do not enforce SSC's contract. |
| [Private export](keys.md#independent-policy-choices) | Explicitly opt in to private PKCS#8 DER or PEM export. Plain and encrypted exports return a `secure_buffer`. | Ordinary .NET software key imports can allow plaintext re-export. OpenSF Linux writes PEM, not raw DER. SSC loaders never persist keys or automatically enable export. Named NCrypt keys never permit private export through SSC. |
| [Password-based encryption](encoding.md#encrypted-pkcs8) | Require explicit password bytes, PBES2/PBKDF2-HMAC-SHA256/AES-256-CBC and 1–1,000,000 iterations. | .NET supports additional profiles. Its [PBES2 reader](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/Common/src/System/Security/Cryptography/PasswordBasedEncryption.cs) requires positive iterations without this SSC ceiling. PFX limits are separate. |
| [Signature bytes](crypto.md#signature-profiles) | Require explicit profiles. ECDSA uses DER, not fixed-width `r \|\| s`. | .NET ECDSA defaults to P1363; request `Rfc3279DerSequence`. Raw signatures cannot replace OpenSF `SignMessage` output, which is a PKCS#7 message. |
| [Self-signing](issuance.md) | Retain the signer, require explicit dates, and require CA status and certificate-signing usage together. | .NET permits more extension and subject forms. OpenSF backdates by one day and can write key material; SSC does neither implicitly. |
| [Trust and self-signatures](validation.md#self-issued-certificates-and-trust) | Use configured anchors and path evidence. Do not infer a self-signature from matching names, path length or trust. | .NET `X509Certificate2.Verify()` evaluates a chain. Neither it nor an issuer pin implements OpenSF's Windows self-signed admission rule. |
| [TLS policy](validation.md#tls-peer-validation) | Validate first, then use the optional callback's decision. Keep the role's purpose mandatory in built-in validation even with additional OIDs. | .NET 11 adds the role OID only to an empty `ApplicationPolicy`. Do not import legacy [OpenSF exceptions](opensf.md#peer-verification-compatibility) into SSC defaults. |
| [CMS encryption](cms.md) | RSA-OAEP SHA-256, MGF1 SHA-256, AES-256-CBC and explicit recipient collections. SKI addressing requires an SKI extension. | Specify `RSAEncryptionPadding.OaepSHA256` in .NET. SSC rejects the legacy RSA key transport used by default OpenSF writers. |
| [CMS signing](cms.md#signed-data) | One issuer/serial signer, one embedded certificate, SHA-256 and no attributes. Signing enforces KeyUsage. | Use `EndCertOnly` and `CheckSignature(true)` in .NET. Chain validation is separate from signature verification. |

Legacy Windows CryptoAPI key acquisition is not supported in v1.
NCrypt acquisition is supported, but a Crypt32 property is not proof that
the caller has permission to use the key.

## Certificates, keys and stores

| .NET reference | OpenSF counterpart or use | SSC contract | Status |
| --- | --- | --- | --- |
| `X509Certificate2`, `X509CertificateLoader` | `CryptoUtility::GetCertificate`, `LinuxCryptUtil::LoadCertificate` | [Single DER/PEM certificate, metadata, public export and SHA-2 fingerprints](x509.md) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp) |
| `X509Certificate2.PublicKey`, `EncodedKeyValue`, `EncodedParameters`, `ExportSubjectPublicKeyInfo` | `X509PubKey` | [Algorithm OID, key value, optional parameters, RSA/EC size, SPKI DER, PEM and SHA-2 pins](crypto.md#certificate-public-keys) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp), [.NET comparison](interop.md) |
| `CopyWithPrivateKey`, key accessors | `CryptoUtility::CreateCertFromKey`, `ReadPrivateKey` | [Associate a key or acquire a Windows NCrypt signer](keys.md) | Supported subset: [OpenSSL and Windows CNG](../../tests/X509.Test.cpp), [native signers](../../tests/WindowsStore.Test.cpp), [.NET exchange](interop.md) |
| `CreateFromPemFile`, `CreateFromEncryptedPemFile` | Combined PEM or explicit companion files | [Bounded file loaders](x509.md#loading) with explicit key format and paths | Supported subset: [OpenSSL and Windows CNG](../../tests/X509.Test.cpp) |
| `CngKey.Create`, `CngKey.Open` | Key container and machine/user selection | [Explicit named NCrypt keys](keys.md#named-windows-keys) | [CurrentUser exchange](../../tests/dotnet/WindowsKeys.cs); machine validation pending |
| `X509KeyStorageFlags.PersistKeySet`, `X509Store.Add` | `CryptoUtility::ImportCertKey`, `InstallCertificate` | [Persist a PFX or PEM identity](stores.md#persist-an-imported-windows-identity) separately from loading | Windows CNG only; explicit exportable source, new non-exportable destination and rollback on installation failure |
| `CngKey.Delete` | Explicit container cleanup separate from certificate removal | [Delete a named Windows key](keys.md#delete-a-named-windows-key) | Software KSP only; SSC rejects shared handles, certificate-derived signers and mismatches detected before deletion. Callers coordinate concurrent name reuse. |
| `CopyWithPrivateKey`, `X509Store.Add` | `CryptoUtility::InstallCertificate` | [Install an existing named key association](stores.md#install-an-existing-windows-identity) without replacement | Windows CNG only; [isolated CurrentUser exchange](../../tests/dotnet/WindowsIdentities.cs) |
| `Pkcs12LoaderLimits`, PFX export | `CertStore::PFXExport`, `CertificateManager::SaveAsPFX` | [Bounded import and explicit encrypted export](encoding.md#pfx-limits-and-selection) | One modern identity plus public certificates: [CNG and OpenSSL](../../tests/X509.Test.cpp), [.NET](interop.md) |
| `ExportPkcs12`, `ExportCertificatePem`, `ExportEncryptedPkcs8PrivateKeyPem` | `LinuxCryptUtil::InstallCoreFxCertificate`, combined PEM | [Create-only identity files](encoding.md#identity-files) at explicit paths | Windows and Linux; encrypted PEM needs a password-aware reader |
| `ImportFromPem`, `ImportPkcs8PrivateKey`, `ExportPkcs8PrivateKeyPem`, `CreateFromPem` | `LinuxCryptUtil::ReadPrivateKey`, `WritePrivateKey` | [Plain PKCS#8, PKCS#1 and SEC1 import; opt-in PKCS#8 DER and PEM export](encoding.md#unencrypted-private-keys) | Supported subset: [OpenSSL and CNG](../../tests/Crypto.Test.cpp), [combined identities](../../tests/X509.Test.cpp), [.NET PEM exchange](interop.md) |
| `ImportEncryptedPkcs8PrivateKey`, `ExportEncryptedPkcs8PrivateKey`, `CreateFromEncryptedPem` | Password-protected identities | [Encrypted PKCS#8](encoding.md#encrypted-pkcs8) | Supported subset: [OpenSSL and CNG](../../tests/Crypto.Test.cpp), [PEM identities](../../tests/X509.Test.cpp), [.NET exchange](interop.md) |
| `ImportFromPem`, `ExportCertificatePems`, `ExportPkcs7Pem` | Bundle exchange | [Public collection codecs](encoding.md#public-collections) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp), [.NET exchange](interop.md) |
| `X509Store.Certificates`, `Add`, `Remove` | `CertStore::OpenMemoryStore` | [Memory store and snapshots](stores.md) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp) |
| `X509Certificate2Collection.Add`, `AddRange`, `Contains`, `Remove`, `RemoveRange`, `Clear` | In-memory candidate lists | [Mutable standalone collections](stores.md#standalone-collections) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp), [.NET comparison](interop.md) |
| `X509Store`, `StoreName`, `StoreLocation`, `OpenFlags` | `CertStore`, `InstallCertificate`, `UninstallCertificate` | [Windows My, Root and CA](stores.md#windows-system-stores) | Supported subset: [Crypt32](../../tests/WindowsStore.Test.cpp), [provider checks](../../tests/X509.Test.cpp), [.NET comparison](interop.md#windows-system-stores) |
| Directory-backed stores | `LinuxCryptUtil::GetCertFiles` | [Read-only public certificate directories](stores.md#directory-stores) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp) |
| `X509Certificate2Collection.Find`, `FindByThumbprint` | `X509FindValue`, `Thumbprint`, `X509FindSubjectAltName` | [Typed filters and algorithm-aware fingerprints](stores.md) | Supported subset: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp), [.NET comparison](interop.md) |
| `X500DistinguishedName`, `X509Extension` | Subject and SAN handling | [Structured names, raw OID lookup, SAN, KU, EKU, SKI, AKI, basic constraints](extensions.md) | Supported: [OpenSSL and Windows Crypt32](../../tests/X509.Test.cpp) |
| `GetNameInfo`, `SerialNumberBytes`, `GetCertHashString` | Display and certificate identifiers | [Simple, DNS, email and URL names, padded serials, explicit SHA-2 hex](x509.md) | Supported: [Windows .NET comparison](interop.md) |
| `X500DistinguishedNameBuilder`, `SubjectAlternativeNameBuilder` | Certificate issuance | [Name and extension construction](extensions.md) | Planned |
| `CertificateRequest.CreateSelfSigned` | `CertificateManager`, `CreateSelfSignedCertificate` | [Explicit self-signed profiles](issuance.md) | Supported subset: [OpenSSL and Windows CNG](../../tests/X509.Test.cpp), [NCrypt](../../tests/WindowsStore.Test.cpp), [.NET verification](interop.md) |
| `CertificateRequest.Create`, `LoadSigningRequest` | Test chains and renewals | [CSR verification and issuer signing](issuance.md) | Planned |
| `X509SignatureGenerator` | Provider-held signing keys | [External signing callbacks and hardware integrations](keys.md) | Deferred |

## Validation and service operation

| .NET reference | OpenSF counterpart or use | SSC contract | Status |
| --- | --- | --- | --- |
| `MatchesHostname` | `SecurityContextSsl::VerifyAsServerAuthCert` | [DNS/IP matching](identity.md#names); wildcard and CN switches default on, bounded ASCII input | Supported |
| `X509Chain`, `X509ChainPolicy`, `X509ChainTrustMode`, `X509ChainStatusFlags` | `GetCertificateChain`, `VerifyCertificate` | [System and custom root trust, extra intermediates, verification time and per-element status](validation.md) | Partial |
| `X509ChainPolicy.ApplicationPolicy` | `GetCertChainContext`, `CertCheckEnhancedKeyUsage` | [All requested EKUs, including client/server purposes and issuer restrictions](validation.md#application-policy) | Supported |
| `X509RevocationMode`, `X509RevocationFlag` | `ApplyCrlCheckingFlag` | [NoCheck by default, Offline with supplied CRLs, all three scopes](revocation.md) | Partial: matches the `SslStream` revocation default. Standalone `X509ChainPolicy` defaults to `Online`, which SSC does not implement. |
| `X509AuthorityInformationAccessExtension`, `CertificateRevocationListBuilder.BuildCrlDistributionPointExtension` | Advertised OCSP, issuer and CRL locations | [Typed URI inspection and issuance](extensions.md#discovery-extensions) | Supported URI profile; no retrieval |
| `X509VerificationFlags` (revocation exceptions) | `IgnoreCrlOfflineError` | [Stage and depth diagnostics](validation.md); only OpenSF decides exceptions | No ignore flags. [Tested subset](../../tests/TlsPolicy.cppm) uses an application callback and simulated outage, not online retrieval. |
| Online revocation and caching | Crypt32 retrieval on Windows; OpenSF outage records | [Evidence sources and cache ownership](revocation.md#retrieval-caching-and-ocsp) | SSC-managed CRL retrieval, caching and delta processing deferred. No implicit revocation cache lookup. |
| `X509Chain` and `SslStream` OCSP handling | Windows chain policy can use OCSP; no standalone OpenSF verifier | [OCSP scope](revocation.md#ocsp-scope) and [platform observations](interop.md#ocsp-reference-observations) | Deferred: response validation, TLS stapling, retrieval and caching. URI discovery remains supported. |
| `CertificateRevocationListBuilder.Load` / `LoadPem`, `X509RevocationReason` | Offline revocation evidence | [Immutable full CRLs, signed serial bytes, metadata, export and signature verification](revocation.md#crl-objects-and-verification) | Supported |
| `CertificateRevocationListBuilder.AddEntry`, `RemoveEntry`, `Build` | Test CA fixtures | [Full v2 CRLs signed with an issuer certificate, immutable result](revocation.md#building-and-signing) | Supported subset: SHA-256 RSA and P-256; no delta CRLs |
| `SslStreamCertificateContext`, `SslCertificateTrust` | `SecurityCredentials::AcquireSsl` | [Role-neutral TLS identity, selected issuers and trust snapshots](tls.md) | Offline only; root handling follows the provider; no store writes or trust advertisement |
| Platform TLS integration | `SSL_CTX` and SSPI credentials | [Optional native bindings](native-interop.md) | OpenSSL and Schannel client/server; Schannel requires explicit post-handshake peer verification |
| `SslClientAuthenticationOptions`, `SslServerAuthenticationOptions`, `CertificateChainPolicy` | `SecurityContextSsl::VerifyCertificate`, `LinuxCryptUtil::VerifyCertificate` | [Connection-scoped verification](validation.md#connection-lifecycle) | `begin_verification` captures options before negotiation on [OpenSSL](../../tests/TlsOpenSSL.Test.cpp) and [Schannel](../../tests/TlsSchannel.Test.cpp). |
| `SslClientAuthenticationOptions.TargetHost` | Server name verification | [TLS target normalization](validation.md#tls-peer-validation) | [OpenSSL](../../tests/dotnet/TlsHandshake.cs): DNS CN fallback only without DNS SANs; IP SAN required for IP targets. Schannel uses Windows SSL policy on the same chain as `SslStream`. Use ASCII A-labels. |
| `AllowTlsResume` | Transport reconnects | [Full authentication](validation.md#full-authentication-and-resumption) | No resumption on the options-based path. [Schannel](validation.md#921---schannel-session-isolation) uses private credentials and a native reconnect check. Raw bindings unchanged. |
| `RemoteCertificateValidationCallback`, `SslPolicyErrors` | OpenSF-specific peer admission | [Per-connection callback](validation.md#application-verification-options) and [stage diagnostics](validation.md#decision-and-diagnostics) | Both adapters validate first and use the callback's certificate decision if supplied. Observed errors and chain trust remain unchanged. No skip or override flag. |
| `TargetHost` plus SSC extensions | `RemoteX509Names`, `X509NameMap::MatchIssuer`, `X509PubKey` | [Additional reference identities and name-bound pins](identity.md#pins-and-opensf) | Both adapters return all matching target indices. OpenSF owns paired issuer rules, pinning and application authorization. |
| `X509Store.Certificates`, `X509Chain.ChainElements`, validation callback | `RefreshIssuersIfNeeded` | [Issuer key restrictions](identity.md#issuer-keys-across-renewal) on the evaluated path, independent of trust anchors | [In-memory policy snapshots](../../tests/TlsPolicy.cppm) tested on both adapters. [Discovery and publication](opensf.md#issuer-store-refresh) stay with the caller. |
| No direct `SslStream` ranking equivalent | `SecurityCredentials::AcquireSsl` | [Stateless credential selection](tls.md#selecting-credentials) | Ranked prepared bindings, exclusive expiration and per-candidate acquisition errors |
| No direct `SslStream` reload equivalent | `RefreshX509CredentialsIfNeeded`, `CertDirMonitor` | [Caller-driven monitoring](tls.md#caller-driven-monitoring) | Refresh returns the published snapshot for notifications; the caller owns scheduling, coalescing and delivery |
| `X509Certificate2` validity and key access, `X509ChainPolicy`, `X509ChainStatus` | `ReportCertHealthIfNeeded_LockHeld` | [Compose existing certificate and chain APIs](health.md) | Application policy; no separate SSC health API |

## Supporting operations and exclusions

| .NET reference | OpenSF counterpart or use | SSC contract | Status |
| --- | --- | --- | --- |
| `CryptographicOperations`, `RandomNumberGenerator` | `SecureString`, `secure_erase`, `GenerateRandomString` | [Secret buffers, comparison and random bytes](core.md) | Supported: [Windows and Linux](../../tests/Core.Test.cpp) |
| `SHA256`, `SHA384`, `SHA512`, `HMACSHA256`, `HMACSHA512` | `ComputeHash`, `ComputeHmac` | [Provider-backed digests and MACs](crypto.md) | Supported: [OpenSSL and CNG](../../tests/Crypto.Test.cpp) |
| `RSA`, `ECDsa` | Key operations | [Ephemeral key generation, RSA-PSS, RSA PKCS#1 and ECDSA signatures](crypto.md#signature-profiles) | Supported subset: [OpenSSL and Windows CNG](../../tests/Crypto.Test.cpp), [.NET exchange](interop.md) |
| `EnvelopedCms` | `EncryptText`, `DecryptText` | [Binary CMS encryption](cms.md); no legacy RSA transport or text encoding | Implemented |
| `SignedCms` | `SignMessage` | [Attached and detached signatures](cms.md#signed-data), not trust evaluation | [Implemented](../../tests/Cms.Test.cpp) on CNG and OpenSSL |
| `PemEncoding` | PEM certificate and key loading | [Labeled PEM blocks](encoding.md) | Planned |
| `System.Formats.Asn1` | No standalone requirement | General-purpose ASN.1 reader/writer | Deferred |
| Authenticode, `ProtectedData` | Windows-specific operations | Platform-only extensions | Deferred |
| Certificate selection UI | Interactive prompts | No implicit UI in service processes | Excluded |
| `SslStream` transport | Security negotiation, framing and connection state | SSC supplies credentials and peer verification; callers drive native TLS and transport I/O | Excluded |
| Application authorization | ACLs, peer exceptions, RBAC and account derivation | Keep in [OpenSF](opensf.md) | Excluded |
