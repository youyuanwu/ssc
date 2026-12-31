# Certificate revocation: CRLs and OCSP

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

**Implemented:** [CRL loading, inspection, export and signature verification](#crl-objects-and-verification).
Chain integration, retrieval, OCSP and CRL generation are proposed.
Revocation is part of [chain validation](validation.md), not a
separate module or a property of a certificate in isolation. A Certificate
Revocation List (CRL) covers certificates within an issuer's stated scope.
An Online Certificate Status Protocol (OCSP) response reports status for
specific certificate identifiers. Neither establishes trust in an issuer.

## Proposed policy and .NET equivalents

Keep **where to get evidence** independent of **which certificates to check**.

| SSC setting on `chain_policy` | .NET equivalent | Meaning |
| --- | --- | --- |
| `revocation_mode::disabled` | `X509RevocationMode.NoCheck` | Skip revocation; report `not_checked`, never `good`. |
| `revocation_mode::offline` | `X509RevocationMode.Offline` | Use supplied evidence only by default. No network requests. |
| `revocation_mode::online` | `X509RevocationMode.Online` | Try local evidence first, then allow bounded retrieval if needed. |
| `revocation_scope::end_certificate_only` | `X509RevocationFlag.EndCertificateOnly` | Check the leaf. |
| `revocation_scope::exclude_root` | `X509RevocationFlag.ExcludeRoot` | Check the leaf and intermediates, excluding the trust anchor. |
| `revocation_scope::entire_chain` | `X509RevocationFlag.EntireChain` | Include the trust anchor. Do not silently reduce this to `exclude_root`. |

[.NET's policy reset](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509ChainPolicy.cs)
selects `Online` and `ExcludeRoot`. SSC keeps `exclude_root` as the default
scope but requires an explicit mode. Unlike .NET, SSC also accepts a
per-evaluation collection of CRLs. Neither `ExtraStore` nor `CustomTrustStore`
in .NET is a CRL collection.

The .NET references are [X509ChainPolicy](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy?view=net-11.0),
[X509RevocationMode](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509revocationmode?view=net-11.0)
and [X509RevocationFlag](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509revocationflag?view=net-11.0).
`DisableCertificateDownloads` controls issuer discovery via Authority
Information Access (AIA), not all revocation traffic. SSC disables issuer
downloads by default; `online` alone does not enable them.

## Proposed example: check a server using supplied CRLs

```cpp
#include <expected>
#include <filesystem>
#include <span>
#include <string_view>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::chain_result> check_offline(
    const ssc::provider_context& ctx,
    const x509::certificate& leaf,
    std::string_view host,
    std::span<const std::filesystem::path> crl_files)
{
    auto policy = x509::chain_policy::tls_server(host, x509::revocation_mode::offline);
    if (!policy) return std::unexpected(policy.error());
    policy->scope = x509::revocation_scope::exclude_root;
    policy->evidence = x509::revocation_evidence::supplied_only;

    for (const auto& path : crl_files) {
        auto crl = x509::certificate_revocation_list::load_file(ctx, path);
        if (!crl) return std::unexpected(crl.error());
        if (auto added = policy->crls.add(*crl); !added)
            return std::unexpected(added.error());
    }
    return x509::chain::build(leaf, *policy);
}
```

The caller must check both the result and `result->trusted`. For a leaf
issued by an intermediate, supply the intermediate's CRL covering the leaf
**and** the root's CRL covering the intermediate. Excluding the root means
not checking the root itself, not ignoring evidence signed by it.
`supplied_only` is the offline default on every backend. An empty collection
does not enable OS caches: a required check without evidence returns
`revocation_unknown`. This restriction does not replace configured trust
anchors. Once caching is implemented, `supplied_and_cached` explicitly
admits SSC-managed local evidence, never ambient OS revocation caches.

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

## Proposed offline evaluation

Initially support full, direct CRLs. Use one SSC evaluator on both backends.
Build and validate the path with native revocation processing off, preserving
all other required checks. In offline mode prohibit network retrieval,
including automatic issuer and root downloads. Bind the evidence evaluation
to the selected path and verification time, not another path built later.
Use the provider to verify signatures. For each selected chain element:

1. Match the issuing certificate, authority key identifier when present,
   distribution point and coverage. Verify the signature and the signer's
   authorization, including `cRLSign` when key usage is present. Do not match
   by issuer display name or serial alone.
2. Require `thisUpdate <= verification_time < nextUpdate` for a usable full
   CRL. Without `nextUpdate` the initial policy cannot establish freshness.
   Never infer good status from stale, future, partial or inapplicable data.
3. Use the newest applicable authenticated list for the same issuer and
   scope. Check the certificate serial and effective revocation time. A valid
   revocation takes precedence over conflicting good evidence.
4. Never treat a delta CRL as a complete list. Reject unsupported indirect,
   partitioned or delta semantics rather than treating uncovered entries as
   good. A missing or unusable source may be replaced by other permitted
   evidence, not by weakening policy.

## Retrieval, caching and OCSP

Expose `certificate::crl_distribution_points()` and `ocsp_responders()` for
inspection without fetching. Online checks may retrieve CRLs from distribution
points and use OCSP for unresolved status. Validate the OCSP response status,
certificate ID, signature, issuer or authorized delegated responder, and
freshness. Require a bounded age when an OCSP response omits `nextUpdate`.
An OCSP `unknown` response is not an assertion of good standing.

Treat certificate-provided URLs as untrusted. Enforce an application URL
policy, finite total retrieval timeout, response-size and request-count
limits, including redirects. Do not require an HTTP client for offline use.
Keep validated caches bounded and separate by provider, issuer and scope;
include the certificate ID for OCSP. Recheck freshness at evaluation time.
Never cache a timeout as a good response or mutate machine trust stores.

## Provider implementation notes

The following .NET runtime sources inform the design, not a requirement to
reproduce every platform-specific outcome:

- **Windows native:** [ChainPal.Windows.BuildChain.cs](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/ChainPal.Windows.BuildChain.cs)
  maps scope and cache-only flags to Crypt32 `CertGetCertificateChain`.
  CNG handles keys, not chain policy. Cache-only is not `supplied_only`;
  evaluate explicit CRLs against the selected path without ambient evidence.
- **OpenSSL on Linux and Windows:** [.NET's OpenSslCrlCache](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCrlCache.cs)
  looks up distribution points and cached lists before downloading.
  [OpenSslX509ChainProcessor](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs)
  rebuilds with CRL checking, handles root scope separately and consults OCSP
  for unresolved status. SSC must not assume an OpenSSL flag alone implements
  `exclude_root`, downloading or OCSP.

## Results and rollout

Report `not_checked`, `good`, `revoked` or `revocation_unknown` per element,
with evidence source and an explicit reason for unknown status. Distinguish
`missing_evidence`, `retrieval_offline`, `stale`, `invalid_signature`,
`wrong_issuer`, `insufficient_scope` and `responder_unknown`. If the cause
cannot be isolated, use `indeterminate`, not `retrieval_offline`. Map .NET's
[Revoked, RevocationStatusUnknown and OfflineRevocation](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainstatusflags?view=net-11.0)
to a revoked verdict, unknown verdict and offline diagnostic respectively.
Required checks that are revoked or unknown yield `trusted == false`.
An invalid policy or an unsupported guarantee returns an API error, not a
trust verdict. Never switch providers to complete a check.

| Stage | Deliverable and acceptance |
| --- | --- |
| P0 | Read, inspect and verify full CRLs; support supplied-only offline evaluation and all three scopes. At a fixed time test revoked leaf and intermediate, absent and expired lists, wrong issuer, invalid signature and equal serials under different issuers. Prove no network access or reliance on ambient caches. |
| P1 | Add distribution point and AIA inspection, bounded retrieval, caching and OCSP. Use a controlled test responder to exercise cache expiry, timeout, wrong certificate ID, unauthorized responder, stale response and conflicting evidence. |
| P2 | Add CRL generation and signing, then delta processing with matching authenticated base lists. Round-trip signed lists with .NET and reject mismatched bases. |

Model the later `certificate_revocation_list_builder` on .NET's
[CertificateRevocationListBuilder](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.certificaterevocationlistbuilder?view=net-11.0)
and its [implementation](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificateRevocationListBuilder.cs):
add or remove entries, build a distribution-point extension and sign a new
list with explicit issuer, CRL number and update times. Keep editing separate
from immutable signed evidence. A decoded builder is not a verified CRL.
