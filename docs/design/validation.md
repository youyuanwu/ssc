# Chain validation and certificate identity

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`chain::build(leaf, policy)` evaluates a certificate against system or custom roots.
It returns `ssc::result<chain_result>`. A successful call means evaluation
completed, **not** that the certificate is trusted.

## Implemented: offline system and custom root trust

`chain::build(leaf)` uses `chain_trust_mode::system`, matching the
[.NET default](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.trustmode?view=net-11.0).
The leaf's provider selects the trust source:

- CNG uses Crypt32's current-user chain engine, including locally available
  issuers and system roots. SSC disables AIA and automatic root updates.
- OpenSSL uses its default CA bundle and directories. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` override them independently. Separate directories with `:`
  on Linux or `;` on Windows. Empty settings disable the corresponding
  sources. With no anchors, validation returns an untrusted path, not an
  operational error. There is no fallback to Windows or .NET user stores.

**Use only trusted CA directories.** Like [.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCachedSystemStoreProvider.cs#L202),
SSC reads regular files nonrecursively, including ordinary filenames and
hashed links. A file does not need a particular extension or an OpenSSL
hash to supply a root. Unavailable files are skipped. SSC reads ordinary
PEM certificates until the first decoding failure in each file, retaining
the valid prefix. Non-self-issued certificates are untrusted intermediates.
The system snapshot is separate from the policy collections and bounded
to 4,096 files, 128 MiB input, 4,096 certificates and 64 MiB DER per build.

In either mode, add untrusted issuer candidates to `extra_store`. Use the
leaf's provider context to construct `chain_policy` for non-default providers.
The two policy collections together may contain up to 4,096 certificates
and 64 MiB of DER. See the [example](../../README.md#validate-a-chain).

**Migration:** callers that populate `custom_trust_store` must now set
`policy.trust_mode = chain_trust_mode::custom_root_trust`. Like .NET, SSC
returns `invalid_argument` for a nonempty custom trust store in system mode.
Custom mode replaces system trust, even when the custom store is empty.
A non-self-issued intermediate in
`custom_trust_store` is an issuer candidate, not a trust anchor. Like
[.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs#L159),
SSC compares the encoded subject and issuer names and places non-matching
entries alongside the other untrusted intermediates in OpenSSL. This lets
a path continue through an issuer in `extra_store`.

Set `verification_time` to UTC `std::chrono::sys_seconds` for reproducible
evaluation, or leave it unset for the current time. Years outside 1950-9999
are invalid. A provider unable to represent a time (notably some Windows
OpenSSL 3 builds) returns `not_supported`. At the exact `notAfter` second,
OpenSSL 3 reports expiration while Crypt32 and OpenSSL 4 accept that second.
SSC does not adjust the requested time. Both SSC trust modes default to
`no_check` and disable issuer downloads. This matches the **revocation**
default of `SslStream`, not the defaults of a standalone
[.NET 11 `X509ChainPolicy`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509ChainPolicy.cs):
`Online`, `ExcludeRoot`, `DisableCertificateDownloads = false`. Set the
managed policy explicitly for offline comparisons. In SSC, set
`revocation_mode` to `offline` and supply [full CRLs](revocation.md) to
check the selected path at the same time. Hostname verification is separate.
For a named server, also require a positive
[`leaf.matches_hostname(expected_host)`](identity.md#names) result. Pass
`true, false` after the host to allow wildcards but require SANs.

Do not rely on a future `verification_time` to forecast intermediate
expiry on Windows. On Windows build 26300, Crypt32 and .NET 11 both
reported a currently valid intermediate as valid beyond its `notAfter`
when the leaf was still valid. The [cross-provider tests](../../tests/TlsPolicy.cppm)
use an intermediate that has already expired, first verifying it at a
historical time and then at the current time with a still-valid leaf and root.

In custom mode, Crypt32 uses an exclusive root store and runs the same
offline base chain policy. Its exclusive engine cannot also
restrict the intermediate store, so SSC stops at any unsupplied issuer and
reports `partial_chain`. OpenSSL uses a fresh `X509_STORE` without default
paths or partial-chain trust. Both require an exact DER match to a supplied
root before reporting trust.

During rotation, use Authority Key Identifiers (AKI) matching the intended
issuer's Subject Key Identifier. With two valid, same-name issuers and no
AKI, [OpenSSL selects the first match without backtracking](https://docs.openssl.org/3.5/man1/openssl-verification-options/#certification-path-building).
If its key is wrong, verification can report `not_signature_valid` even
when a later candidate would work. Crypt32 can select the correct issuer.

`chain_result::elements` owns public certificates (`cert`) in leaf-first
order. The index is the depth. `status` is a `chain_status_flags` mask on
both the result and elements. `not_time_valid` covers early and expired
certificates. An unsupported critical extension can also set `invalid_extension`
on Crypt32. A CA missing `keyCertSign` can yield `invalid_basic_constraints`
on OpenSSL and `not_valid_for_usage` on Crypt32, as in .NET.
`revoked`, `explicit_distrust` and `has_weak_signature` preserve native
findings even with network checks disabled. Absence of `revoked` does not
prove revocation was checked. Unmapped errors set `other`, never success. `native_status`
retains the Crypt32 error mask (or a standalone base policy error) or the
OpenSSL verification code. Crypt32 can report multiple failures and may
report `partial_chain` only on the path. Standalone OpenSSL chains report
the first native failure. [Options-based TLS](#application-verification-options)
also accumulates policy errors on the same path. A clean element alone is
not a trust verdict.

### Self-issued certificates and trust

Separate three questions: do the subject and issuer names match, did the
subject's key sign the certificate, and does the configured policy trust it?
Equal names are not proof of a self-signature. Neither is a one-element
path, `untrusted_root`, or even successful validation against an explicitly
configured anchor. A valid self-signature does not establish trust either.

.NET 11 exposes `SubjectName`, `IssuerName` and `X509Chain.Build`, not a
public `X509Certificate2.IsSelfSigned` verdict.
[`X509Certificate2.Verify()`](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.verify?view=net-11.0)
performs chain validation, not a signature-only check. The
[Unix custom trust loader](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs#L159)
compares encoded names to classify trust candidates, not to prove who signed them.

**Reference experiment:** compare four public RSA-2048/SHA-256 server
certificates under custom trust with issuer downloads and revocation off.
The leaf and CA have different keys and Subject Key Identifiers. Check each
signature independently against both keys over the encoded `TBSCertificate`.
Use the same DER for .NET 11.0.1 on Windows (build 26300) and Linux
(OpenSSL 3.0.13), and the [SSC chain probe](../../tests/dotnet/Chains.cpp)
on Windows with Crypt32 and OpenSSL 4.1.1. The table reports **trust**,
not identical error masks. Each column is a separate policy.

| Certificate | Empty roots | Leaf in extra store only | Leaf as sole anchor | CA as sole anchor |
| --- | --- | --- | --- | --- |
| Signed by its own key | Reject | Reject | Trust | Reject |
| CA signature, different issuer name | Reject | Reject | Reject | Trust |
| CA signature, same name, no AKI | Reject | Reject | Trust on Linux .NET and SSC OpenSSL; reject on Windows .NET and SSC Crypt32 | Reject |
| CA signature, same name, AKI identifies CA key | Reject | Reject | Reject | Trust |

For the same-name certificate without an Authority Key Identifier (AKI),
Windows .NET and SSC Crypt32 reported `NotSignatureValid` when the leaf
was the anchor. With empty roots, Linux .NET reported `NotSignatureValid`
and `UntrustedRoot`, while standalone SSC OpenSSL reported only
`untrusted_root`. With the AKI and CA anchor, all four built the two-element
path. These are observed provider results, not a portable classification rule.

Separate Linux `SslStream` handshakes (TLS 1.2 and 1.3, no callback or
resumption) confirmed the self-signed and same-name/no-AKI cases: only
explicit leaf trust **and** the correct DNS name succeeded. Empty roots,
extra-store-only and wrong-name controls failed.

**Decision:** use existing custom trust for independently provisioned
anchors. Never promote a peer-supplied leaf to a root. Keep an exact leaf
pin distinct from an issuer restriction and require a distinct issuer for
the latter. Do not add a self-signed trust switch or infer self-signing
from chain flags. If an application needs independent signature evidence,
specify that operation separately from trust before adding an API.

### Self-signed anchor rollover

Trusting a self-signed certificate did **not** trust its renewal, even
when both used the same key and subject. Adding both certificates to
custom trust was order-dependent on OpenSSL. Reversing the order changed
which peer succeeded; it did not make both work. **Do not rely on the
first or last configured anchor winning.**

The following results are for two valid non-CA server certificates with
the same DNS SAN. Each was tested as the peer, with both certificates
configured as anchors in **both orders**. All had a Subject Key Identifier
(SKI). Where present, the AKI contained the certificate's own SKI only.

| Old and new certificates | Windows .NET / SSC Crypt32 | Linux .NET / SSC OpenSSL (3.0.13) |
| --- | --- | --- |
| Same subject DN, same key, with or without AKI | Both trusted | Only the first trusted |
| Same subject DN, different keys, no AKI | Both trusted | Only the first trusted |
| Same subject DN, different keys, matching AKIs | Both trusted | Both trusted |
| Different subject DNs, different keys, with or without AKI | Both trusted | Both trusted |

The [OpenSSL chain builder](https://github.com/openssl/openssl/blob/openssl-3.0.13/crypto/x509/x509_vfy.c#L3102)
looks up an issuer and [requires an exact certificate match](https://github.com/openssl/openssl/blob/openssl/openssl-3.0.13/crypto/x509/x509_vfy.c#L3170)
for a self-signed peer. A key identifier cannot distinguish two reissues
with the same key identifier. Rejection here was `UntrustedRoot`, not a
hostname failure.

On Windows, direct verification of the same two same-key certificates in
both orders selected the **second** configured anchor with OpenSSL 3.5.10
and the **first** with 4.1.1. OpenSSL 3.6.5's [store](https://github.com/openssl/openssl/blob/openssl-3.6.5/crypto/x509/x509_lu.c)
compares certificates by subject and [sorts](https://github.com/openssl/openssl/blob/openssl-3.6.5/crypto/stack/stack.c)
using `qsort`, which need not preserve insertion order for equal subjects.
The first issuer found need not be the first certificate supplied.

**Reference experiment:** on the versions above, 96 custom-trust builds
per implementation covered RSA-2048 and P-256, three renewal patterns,
with and without AKI, each peer and four trust lists (old only, new only,
both orders). The [SSC probe](../../tests/dotnet/Chains.cpp) ran on
Windows with both providers using the same DER as .NET. Linux `SslStream`
also reproduced the decisions in 192 TLS 1.2/1.3 handshakes without a
callback or resumption. These are provider observations, not a guaranteed
ordering contract.

**Decision: preserve native verification, not a first-anchor rule.**
Like [.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs#L159),
SSC [loads configured roots](../../src/openssl/openssl_chain.cpp) in the
supplied order. It does not move a matching peer to the front, enable
partial-chain trust or re-evaluate a failed path. Those changes would alter
the trust decision, not just the diagnostics. Do not impose OpenSSL's
observed limitation on Crypt32 either.

The [chain comparison](../../tests/dotnet/Chains.cs) checks single-anchor
rejection and both peers in both orders, including distinct subjects and
rotated keys with and without AKI. The [native TLS fixture](../../tests/TlsPolicy.cppm)
checks same-key overlap separately from [application pins](identity.md#explicit-peer-keys-across-renewal).
For ambiguous pairs both tests compare each SSC verdict with
[direct OpenSSL verification](../../tests/OpenSSLAnchors.cppm) using the
same certificate bytes and anchor order. They require exactly one trusted
peer per order on OpenSSL and both on Crypt32. An OpenSSL rejection must
be a depth-zero self-signed certificate error, reported as `UntrustedRoot`.
If a provider starts finding both exact matches, compare against .NET
on that provider and review the expectations; do not emulate an old rejection.

For routine renewal prefer a stable, independently provisioned CA and
rotate the leaves. If self-signed anchors are required, verify both peers
against the intended trust snapshot on every target platform before
cutover. Do not retry a rejection with a reordered or weaker policy.

## Application policy

`chain_policy::application_policy` corresponds to
[X509ChainPolicy.ApplicationPolicy](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.applicationpolicy?view=net-11.0).
An empty list requests no particular purpose. Supply up to 128 canonical
numeric OIDs of at most 128 bytes each. Use `enhanced_key_usage::server_auth`
or `enhanced_key_usage::client_auth` for the two TLS roles. Listing both
requires **both**, not either. Use distinct OIDs: Crypt32 and .NET on Unix
can disagree on duplicate requests.

- Each certificate, including the root, must permit every requested OID.
  A missing EKU is unrestricted. A present, empty EKU permits no requested
  purpose. `enhanced_key_usage::any` (`2.5.29.37.0`) in a certificate permits
  all purposes. Requesting that OID does not disable checking.
- Microsoft Application Policies (`1.3.6.1.4.1.311.21.10`) takes precedence
  over EKU on the same certificate. Like .NET, SSC reads the policy
  identifier and checks the framing of one optional qualifier field without
  interpreting its contents.
- A mismatch sets `not_valid_for_usage` on the restricting certificate and
  its descendants, preserving other errors.

Even with no requested application purpose, chain validation checks the
encoding of Certificate Policies (`2.5.29.32`), Policy Mappings (`2.5.29.33`),
Policy Constraints (`2.5.29.36`) and Inhibit Any Policy (`2.5.29.54`).
Malformed policy data sets `invalid_policy_constraints` and `invalid_extension`
on the affected certificate and prevents trust. A usage mismatch can be
reported alongside these flags. This is a structural check, not issuance-policy
matching: issuance policy OIDs neither grant nor restrict application purposes.

Crypt32 receives `USAGE_MATCH_TYPE_AND` during path construction. Like
[.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificatePolicy.cs#L249),
SSC checks application policies on the path selected by OpenSSL. A policy
mismatch alone therefore leaves the native OpenSSL verification code at
zero. Check `trusted`, not `native_status`. This is not a complete TLS
credential, KeyUsage, or peer identity check.

## TLS peer validation

**Milestone 9 (standalone v1 complete).** OpenSSL and Schannel implement connection-scoped
verification, optional mutual TLS, structured diagnostics and a
[final policy callback](#application-verification-options). The built-in checks follow the
[.NET 11 `SslStream` verification path](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs)
by default. Path building stays in `ssc::x509`. Use the TLS options
and result through `import ssc.tls;` or
`#include <ssc/tls.hpp>`.

### 9.1 - Authentication options and connection-scoped verification

Use the certificate-related subset of .NET's
[`SslClientAuthenticationOptions`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslClientAuthenticationOptions.cs)
and [`SslServerAuthenticationOptions`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslServerAuthenticationOptions.cs).
These are per-connection inputs, not settings on a shared credential:

```cpp
namespace ssc::tls {
using remote_certificate_validation_callback =
    std::function<result<bool>(const peer_validation_context&)>;

struct ssl_client_authentication_options {
    std::string target_host;
    std::optional<x509::chain_policy> certificate_chain_policy;
    tls::remote_certificate_validation_callback remote_certificate_validation_callback;
    std::vector<std::string> additional_target_hosts;
};

struct ssl_server_authentication_options {
    bool client_certificate_required = false;
    std::optional<x509::chain_policy> certificate_chain_policy;
    tls::remote_certificate_validation_callback remote_certificate_validation_callback;
};
}
```

| Local role | Built-in decision |
| --- | --- |
| Client | Require a server certificate, server-auth purpose and at least one matching DNS name or IP address. Supply a nonempty `target_host` and optionally [additional names](#application-verification-options). |
| Server, default | Do not require a client certificate. Its absence permits one-way TLS but establishes no client identity. If a certificate is presented, validate it for client authentication. |
| Server, `client_certificate_required = true` | Request and require a client certificate and validate it for client authentication. Absence or a failed check rejects mutual TLS. Never apply the server hostname check to a client. |

Like [.NET `SslStream`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/Common/src/System/Net/Security/TargetHostNameHelper.cs),
both clients strip trailing dots **before** checking length and classifying
`target_host`. Supply ASCII DNS names (IDNA A-labels) or IP addresses.
Bracketed IPv6 and numeric scope zero are accepted. Named and nonzero
scopes are rejected. The standalone hostname matcher has a separate contract.

On OpenSSL a DNS SAN takes
precedence over the subject CN, even on mismatch. Only when there is no DNS
SAN does the client allow CN fallback, including on OpenSSL 4.1 and later.
Partial-label wildcards are disabled. IP addresses always require matching
IP SAN bytes, never a numeric DNS SAN or CN. This deliberately differs from
some Windows name checks. The raw OpenSSL binding retains its separate contract.

Schannel uses the normalized target with `CERT_CHAIN_POLICY_SSL` on the
Crypt32 path, like [Windows `SslStream`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/Common/src/System/Net/Security/CertificateValidation.Windows.cs).
The name verdict is separate from path trust. On a failed path a diagnostic
name check can report a simultaneous mismatch, never reverse the failure.

For every presented certificate enforce path trust, validity, signatures,
constraints, Key Usage and the peer's TLS purpose. Use the
[binding's trust snapshot](native-interop.md#preparation-and-lifetime) by
default, or the provider's system sources if absent. An explicitly empty
snapshot trusts no peers. Like [`SslStream` authentication options](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslAuthenticationOptions.cs),
default to `no_check` for revocation. SSC never downloads issuers or CRLs.

As with .NET's `CertificateChainPolicy`, an explicit `certificate_chain_policy`
**replaces** the default chain settings, including the binding's peer trust
source. It does not merge roots. To retain custom trust, supply those roots
and `custom_root_trust` in the policy. Configure [offline revocation](revocation.md)
and supplied CRLs there, not through a second conflicting setting.
[.NET 11 `VerifyRemoteCertificateCore`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs)
adds the remote role's purpose only if `ApplicationPolicy` is empty. SSC
deliberately requires that purpose **in addition to** caller-supplied OIDs.
A custom policy cannot disable certificate presence requirements, hostname checks or native
verification. Reject unsupported settings rather than silently ignoring them.

#### Connection lifecycle

The [OpenSSL](../../include/ssc/tls/openssl.hpp) and
[Schannel](../../include/ssc/tls/schannel.hpp) bindings provide
`begin_verification(options)` overloads for their local role. They return
`ssc::result<verification_context>`, where
`verification_context` is a move-only, adapter-specific object for **one**
connection. The caller retains the binding or [credential snapshot](tls.md#explicit-refresh)
through teardown. The context owns the native connection state, a copy of
the options, the effective trust and issuer inputs, and the cached decision.
No connection may change the shared credential or another connection's policy.

```cpp
// OpenSSL example; the transport supplies the handshake I/O.
ssc::tls::ssl_client_authentication_options options;
options.target_host = "service.example.com";
auto connection = binding.begin_verification(options);
if (!connection) return std::unexpected(connection.error());

auto handshake = negotiate(connection->native_handle());
if (!handshake) return std::unexpected(handshake.error());
auto peer = connection->verify_remote_certificate();
if (!peer) return std::unexpected(peer.error());
if (!peer->accepted) return reject_peer(*peer);
```

Validate the role, names, policy and provider capabilities before processing
the first native handshake token. On an inbound connection the transport
may read an outer authentication header first. It then uses only the
context's native handshake inputs. Do not adopt a connection mid-handshake,
replace its verification settings, or pass different options at completion.

`verify_remote_certificate()` takes no connection or policy argument. It
finishes verification for this context and returns the same owning outcome
on repeated calls, without invoking application code again. A premature call
returns `invalid_state`. On native failure preserve any recorded rejection
or operational error for diagnostics, never an acceptance. The transport
must require **both** successful negotiation and `accepted` before using
application data. The existing raw-handle APIs are a separate integration
path; their Boolean checks cannot finalize an options-based connection.

#### Decision and diagnostics

`verification_context::verify_remote_certificate()` returns an owning
`ssc::result<peer_validation_result>`. `accepted` is the **final**
certificate decision after all configured checks, not a grant of application
access. The certificate, chain and TLS errors model the inputs to .NET's
[`RemoteCertificateValidationCallback`](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.remotecertificatevalidationcallback?view=net-11.0).
The callback receives the observed policy errors even when validation
fails. Preserve the names and bit values of
[`SslPolicyErrors`](https://learn.microsoft.com/en-us/dotnet/api/system.net.security.sslpolicyerrors?view=net-11.0):

```cpp
namespace ssc::tls {
enum class ssl_policy_errors : std::uint32_t {
    none                             = 0,
    remote_certificate_not_available = 1,
    remote_certificate_name_mismatch = 2,
    remote_certificate_chain_errors  = 4
};

enum class validation_stage_status { not_requested, incomplete, passed, failed };

struct peer_validation_stages {
    validation_stage_status path, purpose, name, revocation, callback;
};

struct peer_validation_result {
    bool accepted = false;
    ssl_policy_errors errors = ssl_policy_errors::none;
    std::optional<x509::certificate> certificate;
    std::optional<x509::chain_result> chain;
    peer_validation_stages stages{};
    std::vector<std::size_t> matched_target_indices;
};
}
```

| Observation | `errors` | `accepted` without a callback unless stated |
| --- | --- | --- |
| Required peer certificate absent | `remote_certificate_not_available` | `false` |
| Optional client certificate absent | `remote_certificate_not_available` | `true`, no authenticated client |
| Expected server DNS name or IP does not match | `remote_certificate_name_mismatch` | `false` |
| Path, purpose or requested revocation check fails | `remote_certificate_chain_errors` | `false` |
| Valid TLS peer rejected by the application callback | `none` | `false` |
| Name mismatch accepted by the application callback | `remote_certificate_name_mismatch` | `true` |
| Peer certificate present and all configured checks pass | `none` | `true` |

Preserve the observed flags, combining independent failures with bitwise OR.
Like .NET without a callback, ignore **only** the absence of an optional
client certificate when computing the decision. In that case `certificate`
and `chain` are empty and no client identity is established. Keep path details
in `chain`, including `chain_status_flags` and per-depth evidence. Do not
invent failures for checks that did not run.

Invalid configuration, provider failure or inability to complete a required
check without a known negative verdict returns `std::unexpected(error)`.
A completed rejection is a result with `accepted == false`. The transport
must reject both cases. Neither `result.has_value()` nor `errors == none`
is a substitute for checking `accepted`. A callback can deny a trusted
certificate or accept a completed policy error without changing the evidence.

#### Distinguishing incomplete checks from a clean path

Mark configured stages `incomplete` until conclusive evidence sets them to
`passed` or `failed`. Reserve `not_requested` for inapplicable checks, such
as server hostname matching when verifying a client, or revocation under
`no_check`. With no certificate, report absence directly; no certificate
checks apply to an optional anonymous client. Never accept a peer with an
incomplete required check.

`chain_result::trusted` describes path trust, not a hostname or application
decision. Reuse per-depth chain and revocation evidence. Both providers
check names separately from chain trust, so a mismatch and a chain error
can coexist. A failed path does not imply every possible path error was
discovered. Never turn a skipped check into a pass.

### 9.2 - Native enforcement and callback lifecycle

- **OpenSSL:** each connection owns an `SSL*` with a private `SSL_CTX` for
  session isolation. It retains the binding's trust store and supplemental
  issuers unless a replacement chain policy is supplied. The verifier checks
  the native path, applies additional purpose and offline revocation policy
  to that same path, then calls the optional application callback inside the
  certificate verification hook for a presented certificate. Denial there
  fails the handshake. With no client certificate, finalize policy after
  negotiation. Reading the outcome does not rebuild a path or rerun the callback.
- **Schannel:** the context exposes its [private credential](#921---schannel-session-isolation),
  target, request flags and `CtxtHandle` storage to the [SSPI transport](native-interop.md#peer-verification).
  It requests mutual authentication when configured. After SSPI negotiation,
  `verify_remote_certificate()` checks for resumption before obtaining the
  peer and running the built-in checks and callback. SSPI success
  alone is insufficient to release application data.
  Preserve the existing raw `verify_peer()` contract for legacy callers.

Capture the public leaf and actual path used by the [native binding](native-interop.md)
before provider-owned handles expire. Keep results per connection, not on a
shared credential. A failed handshake stays failed even when only partial
diagnostics are available. Never rebuild a different path to replace the
native verdict or disable verification to obtain a complete report.

#### Full authentication and resumption

Initially require a **full handshake on each options-based connection**.
Unlike .NET's `AllowTlsResume`, this path does not offer resumption yet.
A [resumed OpenSSL session](https://docs.openssl.org/3.4/man3/SSL_CTX_set_cert_verify_callback/)
can reuse a prior verification result without presenting a certificate or
running the hook. A cached TLS verdict cannot prove that this connection's
trust, names, pins or callback were checked.

Prevent session reuse and early data before negotiation. Cover TLS 1.2
session IDs and tickets as well as [TLS 1.3 tickets](https://docs.openssl.org/3.4/man3/SSL_CTX_set_num_tickets/);
disabling a cache alone is insufficient. Do not change shared credentials
to configure one connection. If a backend cannot guarantee full authentication,
return `not_supported` at setup. Reject unexpected resumption or missing
required verification evidence; never reuse another connection's decision.
Renegotiation and post-handshake authentication require a fresh verification
cycle or must be rejected. These restrictions do not change the raw bindings.

#### 9.2.1 - Schannel session isolation

The [Schannel adapter](../../src/windows/windows_tls.cpp) acquires a private `CredHandle`
for each options-based connection, using the binding's selected identity
or anonymous client configuration. Never pass the raw binding's credential
to this handshake. Keep the SSPI target unchanged: [Schannel's client cache](https://learn.microsoft.com/en-us/windows/win32/secauthn/initializesecuritycontext--schannel)
requires the same credential handle as well as the same target. On servers
also set [`SCH_CRED_DISABLE_RECONNECTS`](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-sch_credentials)
at acquisition. Destroy the `CtxtHandle` before freeing its credential.
If acquisition fails, propagate the error; do not retry with the raw handle.

After `SEC_E_OK`, query `SECPKG_ATTR_SESSION_INFO` on **both roles** before
any certificate decision, including optional client authentication. Reject
[`SSL_SESSION_RECONNECT`](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-secpkgcontext_sessioninfo)
and fail closed on query errors. A resumed session can return the expected
peer certificate even though no fresh certificate exchange occurred. Do not
infer resumption from a session ID's presence or from receipt of a ticket.
Forward [final SSPI tokens](native-interop.md#interoperability) as usual.

[.NET 11](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs)
partitions cached credentials by `AllowTlsResume`. Its [Windows implementation](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStreamPal.Windows.cs)
uses the server flag above. On clients it sets `dwSessionLifespan` to
`-1`, applies `SSL_SESSION_DISABLE_RECONNECTS` after the first
`InitializeSecurityContext` call and regenerates the ClientHello on builds
below 22000. SSC chooses handle isolation instead: the [session token](https://learn.microsoft.com/en-us/windows/win32/api/schannel/ns-schannel-schannel_session_token)
is documented only for session IDs, and cannot retract an already generated
ClientHello. The lifespan setting alone did not prevent reuse in testing.

**Reconnect experiment (Windows build 26300, .NET 11.0.1).** For TLS 1.2
and 1.3, each with one-way and mutual authentication, use the same target
and identities. Establish a full connection, then demonstrate resumption
before changing either endpoint. Repeat eight times per configuration.
The in-memory SSPI and `SslStream` probes observed:

| Change after warming the cache | Native resumed | `SslStream` resumed |
| --- | ---: | ---: |
| None | 32/32 | 32/32 |
| Private client credential / client `AllowTlsResume=false` | 0/32 | 0/32 |
| Private server credential with reconnects disabled / server `AllowTlsResume=false` | 0/32 | 0/32 |
| Both restrictions | 0/32 | 0/32 |
| Client control token alone, reusing the warm credential | 4/32 (first retry in each group) | Not applicable |

Check the echoed nonempty TLS 1.2 session ID or TLS 1.3 ServerHello
`pre_shared_key` selection in these fixtures, not handshake size. Both SSPI
session flags agreed with the wire observations. The probes checked peer
identities and exchanged encrypted data in both directions. These results
cover one Windows build, not all supported versions. The [native regression
test](../../tests/TlsSchannel.Test.cpp) warms a raw client/server pair,
confirms resumption on both sides, then isolates one endpoint at a time
and checks for full authentication with and without a client certificate.

#### Chain policy inputs

| Input | Meaning |
| --- | --- |
| Trust anchors | The leaf's [provider](providers.md) supplies the default: OpenSSL trust paths or Windows system roots for CNG. Explicit custom roots replace that source. |
| Extra certificates | Untrusted intermediates for path construction. A supplied self-signed certificate is not automatically trusted. |
| Verification time | Current UTC time unless supplied, allowing repeatable tests. |
| Purpose | Check Key Usage, EKU and path constraints. Keep required application EKU OIDs separate from issuance policy OIDs. Require server authentication for a server and client authentication for a client. |
| Host identity | Use only caller-configured DNS names or IPs, not names learned from the peer. The [standalone matcher](identity.md) cannot override a native TLS decision. |
| [Revocation](revocation.md) | Choose `no_check` (default) or `offline`. Select `end_certificate_only`, `exclude_root` (default) or `entire_chain` independently. |

OpenSSL on Windows does not implicitly use the Windows chain engine. Load
custom roots and intermediates with the same backend as the leaf. Never
retry a failed validation using the other provider's trust source.

Offline checks use only caller-supplied evidence. [Supply CRLs
directly](revocation.md) for every checked issuer. Online revocation and issuer
downloads require separate opt-ins and bounded timeouts. Report missing or
stale evidence as unknown, not good. A checked revocation prevents trust.
Unknown also prevents trust except at the trusted anchor, as in .NET.
If a backend cannot enforce a policy
or network restriction, return `not_supported` rather than approximating it.

### 9.3 - Certificate policy callbacks and remote identities

#### Application verification options

**Always run built-in validation. A callback replaces the certificate
acceptance decision, not the checks.** Follow [.NET 11 `SslStream.VerifyRemoteCertificateCore`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs).
The application can configure `certificate_chain_policy`, but cannot skip
validation. There is no `skip_default_validation` switch, separate override
flag, public default callback or accept-all helper.

##### 9.3.1 - Final certificate policy decision

Both authentication options now use this callback:

```cpp
namespace ssc::tls {
struct peer_validation_context {
    const x509::certificate* certificate;
    const x509::chain_result* chain;
    ssl_policy_errors errors;
    peer_validation_stages stages;
    std::span<const std::size_t> matched_target_indices;
};

using remote_certificate_validation_callback =
    std::function<result<bool>(const peer_validation_context&)>;
}
```

This replaces the two-argument callback. **Migrate existing callers
explicitly.** To retain the previous restrictive behavior for a required peer:

```cpp
options.remote_certificate_validation_callback =
    [settings](const ssc::tls::peer_validation_context& peer) -> ssc::result<bool> {
        if (peer.errors != ssc::tls::ssl_policy_errors::none ||
            !peer.certificate || !peer.chain) return false;
        return settings->is_allowed_cluster_peer(*peer.certificate, *peer.chain);
    };
```

1. Determine certificate presence. For a presented certificate evaluate the
   configured path, purpose, name and revocation checks. Collect the public
   leaf, the actual evaluated path, observed flags and stage results **before**
   invoking application code. A failed path is evidence, not a trusted path.
2. **Without a callback**, keep the [built-in decision](#decision-and-diagnostics):
   reject policy errors except for an absent optional client certificate.
3. **With a callback**, pass the unmodified observations, including policy
   errors. The caller owns the whole certificate decision. `true` accepts
   and `false` rejects, even when the built-in decision would differ.
   Record the decision in `accepted` and the callback stage, not by rewriting
   `errors`, other stages, per-depth evidence or `chain_result::trusted`.
   Propagate `std::unexpected(error)` and translate thrown exceptions into
   errors. Never retry without the callback.

| Observation | No callback | Callback installed |
| --- | --- | --- |
| Valid certificate | Accept | May accept or reject |
| Completed name, trust, purpose or revocation failure | Reject | May accept or reject; preserve all observed errors |
| Optional client certificate absent | Accept anonymously | Callback decides on `remote_certificate_not_available` |
| Required client certificate absent, if negotiation permits an empty response | Reject | Callback decides on `remote_certificate_not_available` |
| Invalid options, provider error, malformed input, unexpected resumption or missing mandatory evidence | Fail closed | No policy override |

Allow a callback on a server even when `client_certificate_required` is
false. Installing it does not itself request a certificate. For a known
absence both pointers are null, no certificate checks apply and no name
matches. Accepting absence **never establishes a client identity or mutual
TLS**. A failed certificate query is not proof of absence.

##### 9.3.2 - Native enforcement and evidence

A completed negative check is distinct from a check that could not run.
For example, an evaluated `partial_chain` is a chain error; a provider
failure that yields no usable chain is not. Never accept with an incomplete
mandatory check. If the provider cannot support the requested callback
semantics, return `not_supported` at setup. If evidence becomes unavailable
during negotiation, fail closed and retain available diagnostics.

An unsupported critical extension is a policy error, not by itself malformed
input. Both adapters reject by default but expose the error to the callback.
Crypt32 also marks that same element `invalid_extension`. An independent
invalid extension, invalid policy encoding or unclassified error still
prevents an override.

- **OpenSSL:** run `X509_verify_cert` once. Collect recognized policy
  failures by depth so a missing issuer or untrusted root does not mask a
  time error. Preserve the first native code for the path and each element;
  combine all observed flags in `status`. Continuing for diagnostics never
  establishes trust. Evaluate purpose and offline revocation against that
  path. Check the leaf independently with
  `X509_check_host` or `X509_check_ip`. Decide a presented certificate inside
  the verification hook before committing a fatal alert. A callback may
  accept a policy error without clearing `SSL_get_verify_result`. For a
  requested client certificate with a callback, allow an empty response
  to reach policy evaluation. Confirm absence after successful negotiation
  with `SSL_get0_peer_certificate`, not merely a missing hook.
- **Schannel:** after SSPI success and the full-handshake check, use the
  peer query and the same Crypt32 chain for trust and name diagnostics.
  Ignore unsupported critical extensions only in the separate name query,
  retaining the original trust and extension errors.
  Apply the callback before releasing application data.

Invoke synchronously once per evaluable authentication without SSC locks.
The context and its pointers and span are borrowed only during the call.
The callback stage is `incomplete` on entry and records `passed` or `failed`
on a Boolean return. Cache the outcome, including errors, across native hook
invocations and repeated result reads. Do not re-enter the connection or
let exceptions cross a native ABI. A callback can run before the handshake
finishes; **no decision can turn a failed TLS handshake into success**.

##### 9.3.3 - Additional server names and match evidence

Clients must supply a valid `target_host`. For a rollover, the application
can add trusted alternatives in `std::vector<std::string> additional_target_hosts`
on `ssl_client_authentication_options`. For example,
`old.example.com` and `new.example.com` may each identify the same service.
Reject empty or malformed entries before negotiation. Alternatives affect
certificate matching only; they do not change routing, SNI or the SSPI target.
The built-in name check passes if at least one reference matches using
native DNS or IP semantics.

Return **all** matching reference indices in configuration order, both
in the callback view and as an owning `std::vector<std::size_t>` in
`peer_validation_result`. Index 0 denotes `target_host`; index `i + 1`
denotes `additional_target_hosts[i]`. An empty list with `name = failed`
means no match; `not_requested` or `incomplete` is not a mismatch.

OpenSSL checks each DNS or IP reference independently. Schannel evaluates
each with `CERT_CHAIN_POLICY_SSL` on the same Windows path. Neither adapter
rebuilds trust or stops at the first match.

#### Authorization boundary

SSC supplies evidence and a certificate decision, not an application rule
engine. [OpenSF](opensf.md#trust-and-authorization) owns [name-to-issuer
rules and pins](identity.md#pins-and-opensf), any explicit trust exceptions,
membership and role assignment. Only grant access after both successful
negotiation and `accepted`, followed by application authorization.

### 9.4 - Compatibility checks

Use the [OpenSF compatibility matrix](opensf.md#peer-verification-compatibility)
as a reference for standalone fixtures, without linking SSC to OpenSF.
Run identical fixtures without a callback, with a default-preserving
callback and with an explicit policy decision. Compare with .NET 11
`SslStream` in each mode. Verify built-in checks still run, including when
the callback accepts a known policy error. Assert unchanged flags, stage
evidence and chain trust, denial of a valid certificate, missing-certificate
decisions, callback errors and exceptions, and exactly one invocation across
repeated reads. Confirm operational failures and failed handshakes cannot
be approved. Changing another connection's options must have no effect.

Test name rollover in both orders, multiple matches and their exact indices,
SAN/CN disagreement and a consumer pairing a name with the wrong issuer.

#### 9.4.4 - Fresh authentication across connections

Test TLS 1.2 and 1.3 reconnects for one-way and mutual TLS. Each new
verification context must perform fresh required checks, not reuse a
previous session's decision. Test unsupported resumption controls explicitly.

In the [shared native fixture](../../tests/TlsPolicy.cppm), retain the first
connection and its credential snapshot, publish a same-name renewal and
authenticate a second connection against the new leaf. Reject the renewed
peer first with a changed callback on the same bindings, then with empty
client trust and no callback. Complete a pending handshake begun before
rotation while the new trust stores are empty: it must still authenticate
the original identities with the original trust and callbacks. Restore
client trust and, for mutual TLS, require rejection by the server until
its client trust is restored too. Verify a fresh connection succeeds after
recovery. Withdrawal must stop new provider lookups without changing cached
decisions or interrupting encrypted traffic on retained connections.

The [OpenSSL fixture](../../tests/TlsOpenSSL.Test.cpp) fixes each protocol
version. For TLS 1.2 session IDs, TLS 1.2 tickets and TLS 1.3 tickets, a raw
client first demonstrates resumption against a raw server. Offer a separately
warmed session to an options-based server with the same identity and session
ID context. Require a full handshake, one client-certificate callback and
no new resumable session. Read a server record before inspecting the client
session so TLS 1.3 tickets have been processed.

Native Schannel uses OS
defaults; the [mixed-provider check](../../tests/dotnet/README.md#windows-tls-handshakes)
uses an OpenSSL peer to force each version across Schannel renewals and
compares the presented identities with `SslStream`.

This is a regression check, not a reconnect API. The caller acquires a
snapshot for each new connection and owns scheduling, settings reload,
coordination of policy and credential updates, and closing old connections.
Withdrawal cannot revoke a snapshot already held by a caller.

#### Compatibility acceptance

Use the [portable reference cases](../../tests/dotnet/README.md#portable-tls-handshakes)
and [Windows interoperability matrix](../../tests/dotnet/README.md#windows-tls-handshakes)
to test the verification API. Compare flags for completed checks,
not exact masks across providers when one stopped early. For an untrusted
peer with a wrong name, require default rejection and distinguish an incomplete
name check from a successful one. Cover one-way
TLS, required and optional client-certificate absence, an invalid presented
client certificate, a missing target host, wrong name with a trusted path,
missing issuer, unrelated root, wrong EKU, expiry and simultaneous failures.
Verify explicit policy precedence, empty custom trust, isolation of two
connections sharing a credential, and result lifetime after
connection teardown. With isolated offline fixtures, test missing revocation
evidence and an explicitly revoked leaf. Verify that offline evaluation
makes no network requests and that a pin alone never changes SSC defaults.
