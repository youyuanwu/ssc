# OpenSF coverage and future integration

[Design index](README.md) | Integration plan

Use [OpenSF at revision `5bd948f3`](https://github.com/youyuanwu/opensf/tree/5bd948f36a037be454ddd98d52176d740ae7d8c8)
as the behavioral reference, not a build dependency. The adapter belongs in
OpenSF. Existing native and managed APIs continue to call OpenSF, which
translates its contracts to SSC. Preserve the original MIT copyright and
license notices for ported code.

## Standalone library roadmap

Prioritize the operations OpenSF needs over broader .NET API coverage.
**Finish and validate the standalone library before starting OpenSF
integration.** Until then, use OpenSF as a behavioral reference only.
Keep tests, disposable fixtures and provider implementations in SSC. Do not
link SSC into OpenSF, add an adapter or switch runtime callers during these
milestones. The compatibility contracts below describe the later integration.

SSC already provides secure buffers and erasure, OS randomness, SHA-2,
certificate inspection and searches, memory and Windows stores, read-only
directory snapshots, RSA and EC signatures, key association, plain and
encrypted PKCS#8, PEM identities and certificates-only PKCS#7.

| Order | Library milestone | OpenSF use case and acceptance criteria |
| --- | --- | --- |
| 1 | [Crypto compatibility](crypto.md) (implemented) | Return a negative verdict for wrong-key RSA signatures on CNG. Match `ComputeHmac` (HMAC-SHA512) and support [legacy SHA-1 certificate lookup](identity.md#identifiers) without adding general SHA-1 signing. |
| 2 | [Usable identities](keys.md) (partial) | Combined and separate PEM files, source paths and non-exportable NCrypt signers are implemented. Legacy CryptoAPI support and machine-scope validation remain. |
| 3 | [Self-signed certificates](issuance.md) (implemented) | Generate client/server identities or explicit CA roots with a retained signer. CSR and issuer-signed workflows are lower priority. |
| 4 | [CMS](cms.md) | Multi-recipient RSA-OAEP SHA-256/AES-256-CBC and single-signer attached or detached SHA-256 signatures. Legacy envelopes are excluded. Trust evaluation belongs to milestone 6. |
| 5 | [PFX and persistence](encoding.md#pfx-limits-and-selection) | Modern PFX exchange, [private file exports](encoding.md#identity-files), [named Windows keys](keys.md#named-windows-keys), installation with [existing](stores.md#install-an-existing-windows-identity) or [imported](stores.md#persist-an-imported-windows-identity) keys and [explicit deletion](keys.md#delete-a-named-windows-key) are implemented. Machine-scope validation remains. |
| 6 | [Peer validation](validation.md) (partial) | Offline system and custom root trust, supplied intermediates, verification time, application policies (including client/server EKU), path diagnostics, separate [DNS/IP matching](identity.md#names) and [offline revocation with supplied CRLs](revocation.md) are implemented. SSC-managed CRL downloads and caching are deferred. |
| 7 | [Native TLS handoff](native-interop.md) | [Offline certificate contexts](tls.md) retain the local identity and selected issuers without serializing private keys. OpenSSL and Schannel bindings support both roles, with [cross-provider TLS 1.2 and 1.3 comparisons](../../tests/dotnet/README.md#windows-tls-handshakes) against .NET. |
| 8 | [Rotation and monitoring](tls.md) (implemented) | [Selection](tls.md#selecting-credentials), atomic replacement and [caller-driven monitoring](tls.md#caller-driven-monitoring) retain live snapshots. OpenSF owns timers, event coalescing, [expiry warnings and health reporting](health.md). |
| 9 | [TLS peer verification](validation.md#tls-peer-validation) (partial) | 9.1-9.3 Both adapters support per-connection verification, a .NET-style final policy callback and all matching server targets. 9.4 Check [OpenSF compatibility](#peer-verification-compatibility). |

After these milestones, apply the [adoption gates](#adoption-gates).
Fabric paths, selector syntax, primary/secondary policy, ACLs, account
derivation, authorization, exception handling and cluster reporting stay
in OpenSF. General external signers and hardware integrations can wait for
a concrete requirement.

## Source inventory

Paths below are relative to
[src/prod/src](https://github.com/youyuanwu/opensf/tree/5bd948f36a037be454ddd98d52176d740ae7d8c8/src/prod/src)
unless noted. `Common/CertStore.cpp` is a Windows wrapper, not the entire
cross-platform implementation.

| Source | Reuse in SSC | Remain in OpenSF |
| --- | --- | --- |
| `Common/SecureString.cpp`, repository `opensf/os/{posix,windows}/System.cpp` | [Erasure and redaction](core.md) with move-only secret storage | Existing wide-string API and trace integration |
| `Common/CryptoUtility.Linux.cpp`, `Common/AccountHelper.cpp` | [Provider hashes, HMAC and key operations](crypto.md) | Account-specific derivation, data layout and password policy |
| `Common/CertStore.cpp`, `Common/CertificateManager.cpp` | [Store ownership](stores.md), PFX export and [self-signing](x509.md) | ACLs, key-container naming and display-name prefix deletion |
| `Common/CryptoUtility.cpp`, `Common/CryptoUtility.Linux.cpp`, `Common/CertificateTypes.h` | Certificate loaders, directory reads, key associations, chains and [CMS](cms.md) | Platform defaults, `ErrorCode` translation, tracing and text conversion |
| `Common/Thumbprint.cpp`, `Common/ThumbprintSet.cpp`, `Common/X509FindValue.cpp`, `Common/X509FindSubjectAltName.cpp`, `Common/X509PubKey.cpp` | Typed selectors, fingerprints, SAN extraction and public key identity | Fabric enum/string parsing and legacy matching rules |
| `Common/SecurityConfig.Certificates.cpp`, `Transport/SecurityContextSsl.cpp` | [Chain status, purpose checks and identity comparisons](validation.md) | Issuer allowlists, peer exceptions, roles and CRL-offline policy |
| `Common/CertDirMonitor.Linux.cpp`, `Transport/SecurityCredentials.cpp`, `Transport/TransportSecurity.cpp` | [Change detection, credential preparation and replacement](tls.md) | File copying, cluster health, refresh settings and transport negotiation |

Do not port `stdafx.h`, Fabric types, the Windows compatibility layer, SF
global initialization or the Common dependency graph. Replace them with
standard types and private provider resources at the point of extraction.

## Compatibility contracts

### C++ integration

Use the [CMake submodule path](cmake.md) from the OpenSF root. Keep SSC
unit tests opt-in and separate from the OpenSF adapter integration suites.

Prefer [named modules](modules.md) in new adapter translation units. For
example, link `ssc::x509_modules`, enable module scanning on the importer
and use `import ssc.x509;`. Existing header consumers can link `ssc::x509`
and include `<ssc/x509.hpp>` without adopting module scanning. Use the
same compiled library for both paths and keep SSC imports out of legacy
public Fabric headers. Build the module interfaces with the importing
toolchain, not a precompiled BMI from another build. Check OpenSF's
`-fshort-wchar` and runtime settings against the [module profile](modules.md);
do not mix incompatible profiles even for header consumers.

### Provider selection

Create an explicit [provider context](providers.md) in the OpenSF adapter.
Use OpenSSL on Linux. On Windows, preserve CNG and the Windows certificate
APIs for named stores, native key references and Windows trust policy.
Allow OpenSSL on Windows for explicitly selected file-based identities and
portable crypto operations. Pass the context through loading, store access
and credential refresh rather than relying on the SSC build default.
Reject incompatible choices before opening a store or changing credentials.
Never retry a failed chain or key operation with a different backend.

OpenSF's Windows `CryptoUtility::GetCertificatePrivateKeyFileName` expects
a legacy CSP handle for `CryptGetProvParam(PP_UNIQUE_CONTAINER)`. Its
acquisition flags returned `NTE_BAD_PROV_TYPE` for Software KSP identities
installed by both SSC and .NET. The future adapter must distinguish NCrypt
from CryptoAPI handles; changing the stored legacy key specification alone
does not make a CNG key a CSP key.

### Store discovery and selection

1. Resolve Linux `My` or an empty store name via `SecurityConfig.X509Folder`
   (default `/var/lib/sfcerts`). Distinguish an explicit file from a directory.
   Preserve configured `.crt`/`.pem` discovery and `.prv` or combined PEM
   key conventions. `LinuxCryptUtil::WritePrivateKey` uses
   `PEM_write_PrivateKey` without a cipher. Use `load_pem_file` with one
   path for a combined identity or two for separate inputs. `source_path()`
   retains the certificate path, not an inferred key filename.
   Do not teach public-only loaders to search for keys. For legacy writers,
   `export_unencrypted_pkcs8_pem()` produces the `PRIVATE KEY` block, not
   the file. The adapter still owns permissions and publication. Keep CoreFX
   user-profile paths out of SSC defaults.

   **Sidecar compatibility:** In the baseline, `ReadPrivateKey` and
   `ReadPrivateKeyPaths` compute `CertPathToPrivKeyPath(x509FilePath)` but
   read `x509FilePath` again before trying the thumbprint-named key. Do not
   assume a same-stem `.prv` is actually loaded. Test combined PEM, same-stem
   and thumbprint-named keys separately before deciding adapter precedence.
2. Linux `GetCertificate` searches recursively, takes the first PEM
   certificate per file and skips unreadable candidates. SSC's directory
   store scans one level, reads every certificate in a bundle and reports
   candidate failures. Where legacy behavior is required, enumerate in the
   adapter, select the first certificate per file and report skipped files
   through SF diagnostics. Do not silently treat an inaccessible directory
   as an empty store.
3. Translate legacy selectors, including SHA-1 thumbprints and Windows
   subject-to-CN fallback where used. Translate an empty collection to
   `CertificateNotFound`. Sort matches by descending expiry, retain equal
   expiries and return the first match for the single-result overload.
4. For transport credentials, use `certificate_selector::select<Binding>`
   separately for each role. Secondary selection depends on whether a primary
   credential was actually acquired, not just found. Keep primary fallback
   and the `UseSecondaryIfNewer` merge policy in the adapter. Compare
   equal-expiry cases explicitly: SSC adds a SHA-256 tie-break.

Replace `SecurityCredentials::AcquireSsl`'s local identity setup with the
[native binding](native-interop.md) for the same role. Keep the binding
alive alongside the connection generation; do not swap the certificate
before its native key and chain have been accepted.

### Self-generated identities

For `SecuritySettings::GenerateClientCert` and `CreateSelfGeneratedCertSslServer`,
generate a key, supply the `CN=` subject and create a self-signed certificate.
OpenSF's `CryptoUtility::CreateSelfSignedCertificate` backdates by one day:
pass `now - std::chrono::days{1}` and the configured expiration explicitly.
Add DNS SANs as a noncritical `subject_alternative_name` when requested.
`rsa_pkcs1_sha256` matches OpenSSL's usual RSA `X509_sign` SHA-256 profile.
SSC uses a fresh positive serial rather than Linux OpenSF's fixed `1`.
It does not write a private-key file, name a container, install a certificate
or change trust. Those are separate operations.

### PKCS#12 interchange

Linux `InstallCoreFxCertificate` writes `PKCS12_create("", "", ...)` and
`ReadPrivateKey` calls `PKCS12_parse` with a null password. The
[native comparison](../../tests/Cms.Test.cpp) exchanges these forms with
SSC using an explicit empty password and exercises CMS decryption.
`identity.export_pkcs12_file(path, "")` creates a new owner-restricted
PFX at an adapter-selected path. Like the [.NET Unix store](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslDirectoryBasedStoreProvider.cs),
the empty-password case relies on file permissions. SSC does not infer a
user directory, choose a thumbprint filename or replace a public entry.
The encrypted PEM writer requires a password-aware reader; it is not a
substitute for OpenSF's unattended legacy plain PEM loading. Older
OpenSSL defaults can produce legacy PFX files outside the SSC profile.
Windows `CertStore::PFXExport` sets `EXPORT_PRIVATE_KEYS` without specifying
PBES2. In a Windows comparison with disposable RSA and EC identities,
those flags produced a SHA-1 MAC. SSC explicitly requests AES-256/SHA-256
and rejects such legacy bundles. No keys are installed by either SSC loader.

### Encrypted and signed data

`Management/CentralSecretService/Crypto.cpp`, `Hosting2/ComConfigPackage.cpp`
and `retail/native/FabricCommon/FabricCommon.cpp` consume certificate-based
encryption. The managed `System.Fabric.Security.EncryptionUtility` also
delegates to native entry points. Stored values must remain readable during
any future migration, but the standalone library deliberately does not
implement legacy RSA transport.

The Windows `CryptEncryptMessage` and Linux `PKCS7_encrypt` defaults use
AES-256-CBC with RSA PKCS#1 v1.5 for ordinary RSA certificates. SSC rejects
those messages. In isolated interoperability checks, `CryptDecryptMessage`
read SSC issuer-and-serial OAEP envelopes. OpenSSL 3.0.13 matched the same
recipient via the Linux OpenSF lookup, but `PKCS7_decrypt` failed;
`CMS_decrypt` recovered the bytes. This is not a drop-in replacement for
either existing writer. A future adapter needs a coordinated reader upgrade
and a separate migration plan for stored values before switching writers.

Keep the legacy UTF-16 byte layout, Base64 wrapping and algorithm identifiers
at the adapter boundary. Do not reinterpret SSC input as a native Linux
`wchar_t` string. Test embedded nulls and non-ASCII text.

The Windows `SignMessage` text overload passes `szOID_RSA_SHA1RSA` to
`CryptSignMessage`. SSC rejects that digest, but verifies attached output
when the native caller requests SHA-256 with an ordinary RSA key. The native
round trip uses PKCS#1 signatures in both directions. Do not assume
`CryptVerifyMessageSignature` supports RSA-PSS on every Windows version:
it verified SSC output locally but not on the Windows Server 2025 runner.
SSC uses CNG for signature verification, not that message API. Linux
`Pkcs7Sign` calls `PKCS7_sign` with flags zero, including signed attributes
and permitting text canonicalization. SSC rejects that profile and signs
exact binary bytes without attributes. `AccountHelper` consumes the complete
serialized message for derivation. Neither a valid signature nor matching
content guarantees byte compatibility; do not substitute the new writer.

### Trust and authorization

Keep cluster peer authorization, issuer-store configuration, role assignment,
revocation exceptions and offline-error caching in OpenSF. Preserve enough
chain and provider detail to make those decisions explicitly. Do not turn
OpenSF-specific exceptions into SSC-wide trust defaults.

Map the effective `SecuritySettings::X509CertChainFlags()` to
[revocation mode and scope](revocation.md) explicitly. A configured callback
can override the platform default in `Common/SecurityConfig.h`:

| OpenSF setting | SSC compatibility |
| --- | --- |
| Linux default `CrlCheckingFlag = 0` | `no_check`. When checking is enabled without `X509_V_FLAG_CRL_CHECK_ALL`, preserve leaf-only scope. |
| Windows default `0x40000000` | `CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT` permits retrieval. SSC's offline `exclude_root` has the same scope but not the same evidence sources. Do not silently substitute `no_check` or offline CRLs. |

For standalone chain diagnostics, distinguish a confirmed retrieval outage
from missing, stale, invalid or revoked evidence. A skipped stage cannot
establish an isolated offline failure. Keep `CrlOfflineErrCache` and any
legacy exception on the OpenSF side. With the [final policy callback](validation.md#application-verification-options),
OpenSF receives built-in validation evidence even on certificate
policy errors. Reject errors by default. An exception must account for
every observed error and require the relevant completed checks; an offline
exception must not hide a simultaneous expiry or name mismatch. Do not
waive a failed handshake or retry a rejected connection. Select the legacy
implementation before negotiation for unsupported configurations.

### Peer verification compatibility

The future adapter translates a snapshot of `SecuritySettings` into
[per-connection options](validation.md#connection-lifecycle). On inbound
connections read the outer `ClientAuthHeader` first, as in
`SecurityContextSsl::CheckClientAuthHeader`, then call `begin_verification`
before processing its TLS payload. OpenSF supplies a callback only when
it needs a custom certificate decision. Neither
settings reload nor credential rotation changes an in-flight decision.

| OpenSF scenario | Proposed integration |
| --- | --- |
| Standard server authentication or mutual TLS | Use built-in verification with the configured target identity, client certificate requirement and trust source. No callback needed. |
| Multiple remote server names and rollover | Choose `target_host` and `additional_target_hosts` from trusted configuration. For each entry in `matched_target_indices`, evaluate only [that name's issuer restrictions](identity.md#pins-and-opensf). Compare against Linux `X509_check_host` and Windows `CERT_CHAIN_POLICY_SSL`. |
| Client subject names and issuer restrictions | Apply OpenSF's client CN comparison and issuer checks in OpenSF. A subject CN is not an alternative to native server hostname verification. |
| Cluster-specific certificate admission | Inspect the public leaf, evaluated path, errors and stages in the callback. Keep the matched rule, separate admin allowlist and role assignment in OpenSF. Do not grant roles from inside the callback. |
| Claims-based client authentication | Select one-way TLS before negotiation, without a client certificate rule or callback. OpenSF must verify claims separately before granting access. |
| Legacy thumbprint-only trust, implicit peer trust, interchangeable TLS purposes or CRL exceptions | Model explicit policy decisions in OpenSF only where the available evidence and provider behavior demonstrate parity. A callback cannot add online retrieval or supply missing mandatory evidence. Otherwise retain the existing transport. |
| Session resumption | The initial SSC verification path requires full authentication. Check backend support before migration; existing session state cannot supply a new policy decision. |

Compare isolated fixtures with `Transport/SecureTransport.Test.cpp` scenarios
for self-signed identities, implicit peer trust, claims with client roles,
issuer stores and renewal. Include a CRL outage alone and combined with an
expired intermediate or a wrong name. Record unsupported configurations before migration;
do not add Fabric types or policy switches to SSC.

The [shared TLS consumer tests](../../tests/TlsPolicy.cppm) exercise the
following subset on both adapters, without linking the OpenSF transport:

- **Issuer rollover:** match each DNS reference against its own immediate
  issuer fingerprint. A root elsewhere in the path cannot satisfy that pin.
- **Thumbprint admission:** compare the legacy leaf thumbprint with and
  without required chain trust. The test exception permits only an isolated
  untrusted root, never a wrong name. This is deliberately narrower than
  OpenSF's `CertChainShouldBeVerified() == false` branch, not a claim of
  parity for arbitrary legacy trust exceptions.
- **Offline CRLs:** a simulated application outage signal permits only
  missing leaf evidence on an otherwise valid path. Missing evidence alone,
  a stale CRL, an authenticated revocation, a wrong name or an expired
  intermediate still rejects. The tests do not exercise retrieval or
  `CrlOfflineErrCache`.

## Adoption gates

1. Build and install SSC in a clean standalone checkout. Build module,
   header and mixed consumers against the installed package without SF
   include paths or compiler flags.
   Run portable fixtures with OpenSSL on Linux and Windows and with CNG on
   Windows. Use identical custom roots when comparing chain results.
2. Capture disposable fixtures and expected outcomes from both platforms.
   Use `Common/CryptoUtility.Test.cpp`, `Common/CertificateManager.Test.cpp`,
   `Common/CertDirMonitor.Test.cpp` and `Transport/Security.functional.test.cpp`
   as starting points, not dependencies of SSC tests.
3. Compare legacy and adapted reads on the same fixtures: selected DER,
   order, key usability, chain status, recovered plaintext and translated
   errors. Compare writes in separate isolated stores, never twice against
   the same live resource.
4. Switch one operation at a time. Start with public certificate reads,
   then key use and writes, CMS and finally live credential refresh. Keep
   unsupported behaviors on their existing implementation until parity is
   demonstrated. Do not retry a failed security check with weaker settings.
