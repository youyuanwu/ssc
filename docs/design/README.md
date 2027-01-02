# SSC design

**Standalone v1 is feature-complete and its public API is frozen.**
The [library README](../../README.md#components) lists the available
components. The [v1 status](api-parity.md#standalone-v1-status) separates
remaining validation work from future extensions and OpenSF adoption.

SSC gives applications a portable way to work with certificates and the keys
behind them. A service should be able to load a PFX, find a renewal, validate
a peer and decrypt a configuration value without depending on OpenSF or
writing separate Windows and Linux implementations.

The API borrows concepts from
[System.Security.Cryptography](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography?view=net-11.0).
Where a .NET equivalent exists, preserve its terminology and semantics in
SSC's `snake_case` style (`X509ChainPolicy.VerificationTime` becomes
`x509::chain_policy::verification_time`). Document intentional differences
in the [API parity checklist](api-parity.md). For SSC extensions, reuse
existing types and introduce new names only for concepts .NET lacks.

SSC uses C++ value types, ranges and RAII rather than reproducing the .NET class
hierarchy. Interoperability means exchanging standard formats and agreeing on
explicit policies, not sharing a runtime or copying platform store layouts.

**One C++ API, two ways to use it.** Prefer `import ssc.x509;` in new code.
Use `#include <ssc/x509.hpp>` in projects without module support. Both expose
the same types and link to the same implementation.

## Design map

| Document | What it specifies | .NET reference |
| --- | --- | --- |
| [API parity checklist](api-parity.md) | Planned, deferred and excluded features across SSC and OpenSF | Feature-by-feature mapping |
| [CMake consumption and tests](cmake.md) | Installed package, Git submodule, bext-ut and CTest | C++ build and test contract |
| [Modules and headers](modules.md) | Named modules, header compatibility, CMake packaging and mixed consumers | C++ distribution model |
| [Core](core.md) | Errors, secure memory, random bytes and ownership | `CryptographicOperations`, `RandomNumberGenerator` |
| [Provider selection](providers.md) | Runtime contexts, build options, platform support and defaults | Explicit SSC backend choice |
| [Provider parity](provider-parity.md) | Shared policies, platform differences and acceptance gates | Cross-platform behavior |
| [Cryptographic operations](crypto.md) | Digests, HMAC, key generation, signatures and export | `SHA256`, `HMACSHA256`, `HMACSHA512`, `RSA`, `ECDsa` |
| [Key lifecycle](keys.md) | Association, persistence, export and external signing | `CopyWithPrivateKey`, `X509KeyStorageFlags`, `X509SignatureGenerator` |
| [Encoding](encoding.md) | DER, PEM, collection formats and bounded PFX processing | `PemEncoding`, `Pkcs12LoaderLimits` |
| [Bounded parsing](parsing.md) | Private decoding and incremental PKCS#12 work limits | `X509CertificateLoader` |
| [Certificates](x509.md) | Loading, inspecting, exporting and requesting certificates | `X509Certificate2`, `X509CertificateLoader`, `CertificateRequest` |
| [Names and extensions](extensions.md) | Structured X.500 names, typed extensions and builders | `X500DistinguishedNameBuilder`, `X509Extension` |
| [Issuance](issuance.md) | CSR verification, CA signing and renewal | `CertificateRequest.Create`, `LoadSigningRequest` |
| [Stores and search](stores.md) | Memory, Windows and directory stores; typed queries | `X509Store`, `X509Certificate2Collection` |
| [Identity matching](identity.md) | Hostnames, fingerprints and evidence for application-owned pins | `MatchesHostname`, `FindByThumbprint` |
| [Trust and validation](validation.md) | Chain evaluation and policy results | `X509Chain`, `X509ChainPolicy` |
| [Revocation](revocation.md) | Full CRLs, supplied-only offline checks and discovery of issuer, CRL and OCSP locations | `X509RevocationMode`, `X509RevocationFlag`, `CertificateRevocationListBuilder` |
| [Certificate health in application code](health.md) | Compose validity, key access and chain checks | `X509Certificate2` and `X509Chain`; the application owns reporting |
| [CMS messages](cms.md) | Multi-recipient encryption and attached or detached signatures | `EnvelopedCms`, `SignedCms` |
| [TLS credentials and rotation](tls.md) | Credential snapshots, renewal and change notifications | `SslStreamCertificateContext` plus refresh support |
| [Native TLS handoff](native-interop.md) | Optional OpenSSL and Schannel bindings and lifetimes | Provider-specific integration |
| [TLS peer validation](validation.md#tls-peer-validation) | OpenSSL and Schannel verification, multiple server names, stage diagnostics and a [final policy callback](validation.md#application-verification-options) after built-in checks | `SslStream` authentication options, `RemoteCertificateValidationCallback` and `SslPolicyErrors` |
| [OpenSF migration](opensf.md) | Source inventory, compatibility adapter and acceptance tests | Service Fabric native and managed consumers |
| [Interoperability](interop.md) | Cross-provider, .NET and OpenSF test plan | Bidirectional format and policy tests |

## Architecture

Each component has one named module and one self-contained header. Both
expose the listed dependencies. No component depends on OpenSF.

| Module | Header | Component library | Direct SSC dependency |
| --- | --- | --- | --- |
| `ssc.core` | `<ssc/core.hpp>` | `ssc::core` | None |
| `ssc.crypto` | `<ssc/crypto.hpp>` | `ssc::crypto` | `ssc.core` |
| `ssc.x509` | `<ssc/x509.hpp>` | `ssc::x509` | `ssc.crypto` |
| `ssc.cms` | `<ssc/cms.hpp>` | `ssc::cms` | `ssc.x509` |
| `ssc.tls` | `<ssc/tls.hpp>` | `ssc::tls` | `ssc.x509` |

For example, a certificate consumer links only the X.509 module target and
its transitive dependencies, not CMS or TLS:

```cmake
find_package(ssc CONFIG REQUIRED COMPONENTS modules)
target_link_libraries(my_service PRIVATE ssc::x509_modules)
set_property(TARGET my_service PROPERTY CXX_SCAN_FOR_MODULES ON)
```

Header consumers link `ssc::x509` directly without the `modules` package
component. See [CMake consumption](cmake.md) for complete examples, including
the Git submodule path.

Keep public interfaces in `modules/` and headers in `include/ssc/`.
[Internal modules](modules.md#private-implementation-units) separate `src/core/`,
`src/encoding/`, `src/crypto/` and `src/x509/` from the native providers in
`src/openssl/` and `src/windows/`. CMake selects [OS implementations](modules.md#private-implementation-units)
from `src/windows/` or `src/linux/` independently of the crypto provider.
Use system OpenSSL 3 on Linux and Windows. Windows also supports a native backend
using CNG and Windows certificate APIs. [Provider contexts](providers.md)
let a Windows process use both backends without changing global state.
Only the optional TLS integration needs TLS-specific dependencies.
The five portable interfaces expose no OpenSSL structures or Windows handles.
Only the [opt-in TLS bindings](native-interop.md) expose native types. No
interface depends on Fabric headers, compiler-specific `wchar_t` widths or a
global configuration object.

**Prefer native provider operations.** Keep portable policy, safety checks
and .NET compatibility in SSC. See [when to delegate to a provider](provider-parity.md#when-to-delegate-to-a-provider)
before adding a decoder or implementing a provider operation in shared code.

**A store finds candidates. A chain evaluates trust. An application authorizes
an identity.** None of these operations substitutes for the next. For example,
adding a certificate to a personal store must not grant it authority to issue
certificates or access a service.

## Delivery order

Phases 1-5 define the standalone v1 feature set. The criteria below describe
how to validate it, not a claim that every deployment has been tested.
Phase 6 is a separate project subject to the [OpenSF adoption gates](opensf.md#adoption-gates).

| Phase | Deliverable | Exit criterion |
| --- | --- | --- |
| 1 | Core, dual interfaces and provider-backed crypto | Test installed module, header and mixed consumers with OpenSSL on both platforms and CNG on Windows, including dual-provider builds. |
| 2 | Certificates, extensions, keys, encoding and stores | Run the [store example](stores.md) on both platforms and exchange PFX files with .NET. |
| 3 | Self-signing, chains, identity and offline CRLs | Create self-signed identities and validate an isolated test hierarchy at a fixed time on both providers, including revoked leaves and intermediates. |
| 4 | CMS | Exchange OAEP envelopes and attached and detached signed messages with .NET; verify rejection of legacy OpenSF transport. |
| 5 | TLS credentials, rotation and peer diagnostics | Renew without dropping connections or publishing an unusable key, and compare [peer diagnostics](validation.md#tls-peer-validation) with `SslStream`. [CRL downloads and caching](revocation.md#retrieval-caching-and-ocsp) and [OCSP validation and stapling](revocation.md#ocsp-scope) are deferred. |
| 6 | OpenSF adoption | Compare legacy and adapted behavior before retiring each legacy path. |

Use [bext-ut and CTest](cmake.md) for native unit tests. Only test builds
fetch bext-ut, and only when the parent has not supplied it. SSC requires
no vcpkg toolchain. Run interoperability and application integration as
separate jobs. Use disposable test identities
and isolated stores, never production keys or changes to system trust.

## Scope limits

SSC wraps established providers; it does not implement cryptographic algorithms,
a TLS protocol stack, a distributed secret store or an authorization system.
Account provisioning, generic ACL administration, claims, RBAC and wire
protocols stay with applications. Windows Authenticode verification and
OS-bound secret protection are possible later extensions, not portable
guarantees of the initial library.
