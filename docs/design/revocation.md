# Certificate revocation: CRLs and OCSP

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

**Implemented:** [CRL loading, inspection, export and signature verification](#crl-objects-and-verification),
[building and signing](#building-and-signing) and [offline chain evaluation](#offline-evaluation).
**Deferred:** SSC-managed CRL downloads, caching, delta CRL processing,
[OCSP response validation and TLS stapling](#ocsp-scope).

Revocation is part of [chain validation](validation.md), not a
separate module or a property of a certificate in isolation. A Certificate
Revocation List (CRL) covers certificates within an issuer's stated scope.
An Online Certificate Status Protocol (OCSP) response reports status for
specific certificate identifiers. Neither establishes trust in an issuer.

## Policy and .NET equivalents

Keep **where to get evidence** independent of **which certificates to check**.

| SSC setting on `chain_policy` | .NET equivalent | Meaning |
| --- | --- | --- |
| `revocation_mode::no_check` | `X509RevocationMode.NoCheck` | Default. Skip revocation; report `not_checked`, never `good`. |
| `revocation_mode::offline` | `X509RevocationMode.Offline` | Use only supplied CRLs. No network requests or ambient revocation caches. |
| `revocation_flag::end_certificate_only` | `X509RevocationFlag.EndCertificateOnly` | Check the leaf. |
| `revocation_flag::exclude_root` | `X509RevocationFlag.ExcludeRoot` | Default. Check the leaf and intermediates, excluding the trust anchor. |
| `revocation_flag::entire_chain` | `X509RevocationFlag.EntireChain` | Include the trust anchor. Reject a known revocation but tolerate unknown status at the anchor. |

[.NET 11's standalone policy reset](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509ChainPolicy.cs)
selects `Online` and `ExcludeRoot`. SSC keeps `exclude_root` as the default
scope but defaults to `no_check`, like
[`SslStream` authentication options](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslAuthenticationOptions.cs).
SSC does not implement `Online`. Unlike .NET, SSC accepts a
per-evaluation collection of CRLs. Neither `ExtraStore` nor `CustomTrustStore`
in .NET is a CRL collection.

The .NET references are [X509ChainPolicy](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy?view=net-11.0),
[X509RevocationMode](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509revocationmode?view=net-11.0)
and [X509RevocationFlag](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509revocationflag?view=net-11.0).
`DisableCertificateDownloads` controls issuer discovery via Authority
Information Access (AIA), not all revocation traffic. SSC disables issuer
downloads in both modes.

## Example: check a chain using supplied CRLs

```cpp
#include <expected>
#include <filesystem>
#include <span>
#include <utility>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::chain_result> check_offline(
    const ssc::provider_context& ctx,
    const x509::certificate& leaf,
    std::span<const std::filesystem::path> crl_files)
{
    x509::chain_policy policy(ctx);
    policy.revocation_mode = x509::revocation_mode::offline;
    policy.revocation_flag = x509::revocation_flag::exclude_root;

    for (const auto& path : crl_files) {
        auto crl = x509::certificate_revocation_list::load_file(ctx, path);
        if (!crl) return std::unexpected(crl.error());
        policy.crls.push_back(std::move(*crl));
    }
    return x509::chain::build(leaf, policy);
}
```

The caller must check both the result and `result->trusted`. For a leaf
issued by an intermediate, supply the intermediate's CRL covering the leaf
**and** the root's CRL covering the intermediate. Excluding the root means
not checking the root itself, not ignoring evidence signed by it.
An empty collection does not enable OS caches. `chain::build` validates
the policy before native evaluation: at most 128 CRLs and 64 MiB of total
CRL DER, all using the leaf's provider. These limits are separate from
the certificate limits. Supplying evidence does not switch on checking.

## CRL objects and verification

[`certificate_revocation_list`](../../include/ssc/x509.hpp) is an immutable, owning value bound to a
[provider](providers.md). `load(bytes)` and `load_file(path)` accept one
DER or PEM (`X509 CRL`) object, with optional leading context overloads.
Unlike .NET `LoadPem`, SSC requires a single object and rejects trailing
objects. `crl_limits` defaults to 16 MiB input, 8 MiB DER and 100,000
entries. Callers can lower these limits. The DER reader also bounds depth
to 32 and element count to 1,000,000. Loading does **not** authenticate the list.

| API | Contract |
| --- | --- |
| `issuer()`, `issuer_name()` | Formatted issuer and a borrowed structured name with the original encoding. |
| `authority_key_identifier()`, `number()` | Optional typed AKI and unsigned big-endian CRL number bytes without sign padding. Zero is one zero byte; absence is distinct from zero. |
| `this_update()`, `next_update()` | UTC publication time and optional next update. An encoded `1601-01-01T00:00:00Z` is distinct from an omitted field. |
| `entries()`, `find(serial)` | Borrow entries in encoded order or copy the last exact match, following .NET `RemoveEntry` search order. A miss alone is not a verdict. |
| `verify_signature(issuer)` | Return `ssc::result<bool>` for the signature only. This does not establish scope, freshness or issuer trust. |
| `export_der()`, `export_pem()` | Return public, signed CRL data without re-signing it. |

`revoked_certificate::serial_number` holds the original big-endian INTEGER
contents, including a leading sign byte as in .NET `SerialNumberBytes`.
Use `certificate::serial_number_bytes()`, not the normalized magnitude.
`revocation_time` is UTC and `reason` is an optional `revocation_reason`
using .NET's numeric values. Missing and explicit `unspecified` are distinct.

The [shared loader](../../src/x509/crl.cpp) checks the signed envelope,
v1 (version omitted) or v2, matching inner and outer signature algorithm
encodings, entry limits and extension identifiers before native import.
Duplicate identifiers in one extension list return `duplicate_extension`.
Delta indicators,
issuing distribution points, certificate-issuer entries, `remove_from_crl`
and unrecognized critical extensions return `not_supported`.
Crypt32 cannot represent dates before the Windows FILETIME epoch (1601);
the Windows native provider reports `not_supported` for these dates and
`invalid_encoding` for malformed dates.

[Crypt32](../../src/windows/crypt32_crl.cpp)
and [OpenSSL](../../src/openssl/openssl_crl.cpp) decode the native list,
issuer, times and extensions, and verify the original signature with the
supplied certificate's public key. The certificate and CRL must use the
same provider. A mismatched RSA/ECDSA key family returns
`crypto::key_errc::incompatible_key`. A bad signature or a wrong key of
the expected family returns `false`; operational errors are separate.
There are no downloads, store changes or implicit chain builds.

## Building and signing

The [builder](../../src/x509/crl_builder.cpp) follows .NET 11's
[CertificateRevocationListBuilder](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.certificaterevocationlistbuilder?view=net-11.0).
Start with an empty `certificate_revocation_list_builder`. It owns its
entries but no key or provider. Moving a builder leaves the source empty
and reusable with its full entry and byte limits. See the [signing example](../../README.md#sign-a-certificate-revocation-list).

- `add_entry(certificate_or_serial, revocation_time, reason)` copies only
  the certificate's serial, or takes the original minimally encoded signed
  INTEGER contents. The caller is responsible for choosing certificates
  issued by this CA. Omitted time means current UTC; omitted reason means
  no reason extension. As in .NET, `remove_from_crl`, `aa_compromise` and
  undefined codes are not supported for new entries.
- Entry order and duplicates are preserved. `remove_entry(serial)` removes
  the last exact match and returns false if absent.
- `build(issuer, crl_number, next_update, scheme, this_update)` signs a
  full v2 list with the issuer's private key. Supply a nonnegative integer
  or minimal unsigned big-endian magnitude (zero is one zero byte).
  `this_update` defaults to current UTC. `next_update` must be later.
  As for SSC certificate issuance, use whole UTC seconds in years 1950-9999.
  The builder accepts up to 100,000 entries; the signed DER must fit 8 MiB.
- The issuer must be a CA according to Basic Constraints and permit
  `crl_sign` if KeyUsage is present. The authority identifier contains
  the issuer's SKI when available, otherwise its issuer name and serial.
  This does not check the CA's trust, validity or prior CRL numbers.
- Choose RSA PKCS#1, RSA-PSS or P-256 ECDSA with SHA-256. [Crypt32](../../src/windows/crypt32_issuance.cpp)
  encodes the signed fields and uses the associated SSC key; [OpenSSL](../../src/openssl/openssl_issuance.cpp)
  uses native `X509_CRL` construction and signing. If the provider cannot
  add a requested reason or CRL number, the build fails before signing.
  No private export is required. Unlike .NET's byte-array result, SSC returns an immutable
  `certificate_revocation_list` on the issuer's provider. It can be used
  directly in a chain policy or exported. Signing does not publish the list.

## Offline evaluation

The [shared evaluator](../../src/x509/chain.cpp) uses the native path and
its exact verification time. It never rebuilds the chain, downloads issuers
or consults a revocation cache. It supports only full, direct CRLs.

1. Use the next certificate on the selected path as issuer. Match the
   certificate issuer, CRL issuer and signer subject as distinguished names,
   not display strings or just DER. OpenSSL uses `X509_NAME_cmp`. On Windows
   `CertCompareCertificateName` distinguishes equivalent string encodings,
   so SSC compares Crypt32-decoded attributes with ASCII case and whitespace
   normalization, preserving attribute OIDs, RDN order and grouping.
2. Compare the CRL AKI key identifier with the issuer's SKI when both exist.
   An absent SKI is not a mismatch. An AKI issuer/serial pair must match the
   signer's issuer name and exact serial. Require `cRLSign` if KeyUsage is
   present. Always verify the signature with the selected issuer's key.
3. As in .NET on Unix, an authenticated matching serial means **revoked**,
   even on an expired or not-yet-current list, without `nextUpdate`, or with
   a future entry date. The date is metadata, not a filter. A different list
   omitting the serial cannot clear a revocation. Only a **good** outcome
   requires `thisUpdate <= verification_time < nextUpdate`. SSC deliberately
   requires both bounds for good status, even where .NET accepts a list
   without a deadline. Among equivalent outcomes prefer the latest
   `thisUpdate`; ties keep input order.
4. Work from the anchor toward the leaf. As in .NET on Unix, a revoked
   issuer makes its checked descendants unknown. Unknown status at the root
   adds no error, including when the root is also the leaf. A self-issued
   untrusted root remains `untrusted_root`. An authenticated revocation of a
   checked root still fails. Never exempt the last certificate of a partial path.

`chain_element::revocation` contains a `status` (`not_checked`, `good`,
`revoked` or `unknown`), a `failure` reason for unknown status, and the
optional `crl_index` in the original policy for authenticated evidence.
Reasons distinguish missing or revoked issuers, unauthorized signers,
missing evidence, wrong authority identifiers, invalid signatures, stale
or future lists and missing update deadlines.

Issued certificates with unknown status set `revocation_status_unknown`.
OpenSSL also sets `offline_revocation`, as in .NET on Unix. On Windows,
checked non-root certificates with unknown status receive the extra bit
when the path is partial or ends at an untrusted root, even without a URL.
On an anchored path, `CryptGetObjectUrl` checks for an advertised CRL or
OCSP source using extensions only, without fetching. Neither flag proves
a network failure. The per-element failure reason is unchanged.
`revoked` and required unknown results make
`trusted` false without clearing existing chain errors or changing native
status codes. Operational failures and invalid policies return API errors.

## Retrieval, caching and OCSP

**Keep SSC-managed CRL downloads and caching out of the current scope.**
OpenSF has no portable CRL downloader to replace. On Windows it delegates
online checks to Crypt32; on Linux it sets OpenSSL verification flags
without fetching CRLs. Callers can inspect
[AIA and CRL distribution points](extensions.md#discovery-extensions) with
`certificate::get_extension<T>()` and supply CRLs directly for offline checks.

Do not confuse three different caches:

| Owner | What it stores | Effect on validation |
| --- | --- | --- |
| Crypt32 or .NET on Unix | Revocation evidence available to the chain engine | .NET `Offline` can use cached evidence. `Online` permits retrieval when needed; it does not force a download on every build. |
| OpenSF `CrlOfflineErrCache` | Per-certificate failure records, not signed CRLs | When outage policy permits, OpenSF temporarily masks revocation flags. Suppression is not proof of good status. |
| SSC verification context | The decision for one authentication | Repeated reads return that result. A new connection evaluates its own policy; it does not inherit CRLs from an earlier evaluation. |

SSC `offline` means **supplied only**, not system cache only. The
[Linux cache isolation test](../../tests/dotnet/CachedRevocation.cs)
demonstrates the difference. Do not map an OpenSF configuration requiring
online checks to `offline` or `no_check`. Keep that configuration on its
[existing implementation](opensf.md#trust-and-authorization) until the
required provider behavior is available. Delegating to a native engine
would be a separate capability, not a reason to change `offline`.

### OCSP scope

**Keep URI discovery, defer response processing.** SSC can issue and
enumerate OCSP responder URIs in [AIA](extensions.md#discovery-extensions).
An advertised endpoint is not evidence. SSC does not expose an OCSP
response input, use a staple for its certificate decision, or fetch,
cache or serve OCSP responses. Its `offline` mode still requires supplied
CRLs. Neither OCSP validation nor stapling is an initial release gate.

.NET 11 exposes revocation policy through `X509Chain` and `SslStream`,
not a public standalone OCSP response verifier. OpenSF's Windows transport
uses Crypt32 chain flags; its Linux transport configures OpenSSL CRL checks.
Neither requires an application-facing OCSP parser. The
[reference handshakes](interop.md#ocsp-reference-observations) also show
why a response verifier alone would not establish TLS parity.

Revisit these capabilities separately when a consumer requires them:

- **Supplied responses:** bind the response to the certificate and issuer on
  the selected path. Check response status, certificate ID, signature,
  responder authorization and freshness, including a bounded age without
  `nextUpdate`. Never treat `unknown` as good or silently clear revocation
  from another authenticated source.
- **TLS stapling:** distinguish requesting and consuming a peer's staple
  from supplying a local staple. Verify when the response becomes available
  for each TLS version before promising a decision at the certificate hook.
- **Retrieval and caching:** require an explicit network policy. Neither
  of the preceding features should implicitly enable downloads.

Treat certificate-provided URLs as untrusted. Enforce an application URL
policy, finite total retrieval timeout, response-size and request-count
limits, including redirects. Do not require an HTTP client for offline use.
Keep validated caches bounded and separate by provider, issuer and scope;
include the certificate ID for OCSP. Recheck freshness at evaluation time.
Never cache a timeout as a good response or mutate machine trust stores.

## Provider implementation notes

The following .NET runtime sources inform the design, not a requirement to
reproduce every platform-specific outcome:

- **Windows native:** [ChainPal.Windows.BuildChain.cs](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/ChainPal.Windows.BuildChain.cs)
  maps scope and cache-only flags to Crypt32 `CertGetCertificateChain`.
  CNG handles keys, not chain policy. Cache-only is not supplied-only;
  evaluate explicit CRLs against the selected path without ambient evidence.
- **.NET on Linux:** [OpenSslCrlCache](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCrlCache.cs)
  checks memory and disk for a distribution point's CRL before downloading.
  [OpenSslX509ChainProcessor](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs)
  rebuilds with CRL checking, handles root scope separately and consults OCSP
  for unresolved status. SSC must not assume an OpenSSL flag alone implements
  `exclude_root`, downloading or OCSP.

## Rollout

| Stage | Deliverable and acceptance |
| --- | --- |
| P0 | Read, inspect and verify full CRLs; support supplied-only offline evaluation and all three scopes. At a fixed time test revoked leaf and intermediate, absent and expired lists, wrong issuer, invalid signature and equal serials under different issuers. Prove no network access or reliance on ambient caches. |
| P1 | Distribution point and AIA URI inspection and issuance are implemented. CRL downloads and caching, OCSP response processing and TLS stapling are deferred. |
| P2 | Full CRL generation and signing are implemented. Delta processing with matching authenticated base lists remains deferred. |
