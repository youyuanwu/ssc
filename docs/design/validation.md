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
SSC does not adjust the requested time. Both trust modes default to .NET
`NoCheck` and `DisableCertificateDownloads = true`. Set `revocation_mode`
to `offline` and supply [full CRLs](revocation.md) to check the selected
path at the same time. Hostname verification is separate.
For a named server, also require a positive
[`leaf.matches_hostname(expected_host)`](identity.md#names) result. Pass
`true, false` after the host to allow wildcards but require SANs.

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
report `partial_chain` only on the path. OpenSSL normally reports its first
failure at a specific depth. A clean element alone is not a trust verdict.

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

**Milestone 9 (partial).** OpenSSL and Schannel implement connection-scoped
verification for a single server name, optional mutual TLS, an application
callback and structured diagnostics. The identity rules in 9.3 remain
planned. The built-in checks follow the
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
using remote_certificate_validation_callback = std::function<
    result<bool>(const x509::certificate&, const x509::chain_result&)>;

struct ssl_client_authentication_options {
    std::string target_host;
    std::optional<x509::chain_policy> certificate_chain_policy;
    tls::remote_certificate_validation_callback remote_certificate_validation_callback;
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
| Client | Require a server certificate, server-auth purpose and a matching DNS name or IP address. Supply a nonempty `target_host`. [Additional names](#application-verification-options) are planned. |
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
and supplied CRLs there, not through a second conflicting setting. Additional
application purposes cannot remove the required TLS purpose. A custom policy
cannot disable certificate presence requirements, hostname checks or native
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
SSC does not expose an accept-on-error callback. Preserve the names and bit values of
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
};
}
```

| Observation | `errors` | `accepted` |
| --- | --- | --- |
| Required peer certificate absent | `remote_certificate_not_available` | `false` |
| Optional client certificate absent | `remote_certificate_not_available` | `true`, no authenticated client |
| Expected server DNS name or IP does not match | `remote_certificate_name_mismatch` | `false` |
| Path, purpose or requested revocation check fails | `remote_certificate_chain_errors` | `false` |
| Valid TLS peer rejected by the application callback | `none` | `false` |
| Peer certificate present and all configured checks pass | `none` | `true` |

Preserve the observed flags, combining independent failures with bitwise OR.
Like .NET without a callback, ignore **only** the absence of an optional
client certificate when computing the decision. In that case `certificate`
and `chain` are empty and no client identity is established. Never ignore a
presented but invalid certificate. Keep path details
in `chain`, including `chain_status_flags` and per-depth evidence. Do not
invent failures for checks that did not run.

Invalid configuration, provider failure or inability to complete a required
check without a known negative verdict returns `std::unexpected(error)`.
A completed rejection is a result with `accepted == false`. The transport
must reject both cases. Neither `result.has_value()` nor `errors == none`
is a substitute for checking `accepted`. The OpenSSL name check can stop
before path signatures are verified. In that case the result retains the
leaf, reports a name mismatch and leaves `chain` empty and `path` incomplete.

#### Distinguishing incomplete checks from a clean path

Mark configured stages `incomplete` until conclusive evidence sets them to
`passed` or `failed`. Reserve `not_requested` for inapplicable checks, such
as server hostname matching when verifying a client, or revocation under
`no_check`. With no certificate, report absence directly; no certificate
checks apply to an optional anonymous client. Never accept a peer with an
incomplete required check.

`chain_result::trusted` describes path trust, not a hostname or application
decision. Reuse per-depth chain and revocation evidence. [OpenSSL](https://docs.openssl.org/3.4/man3/X509_verify_cert/)
may stop at an untrusted root before checking the name. Report the chain
error and `name = incomplete` in that case. If the provider independently
establishes a mismatch, report both flags. Never turn a skipped check into
a pass or waive an error to obtain more diagnostics.

### 9.2 - Native enforcement and callback lifecycle

- **OpenSSL:** each connection owns an `SSL*` with a private `SSL_CTX` for
  session isolation. It retains the binding's trust store and supplemental
  issuers unless a replacement chain policy is supplied. The verifier checks
  the native path, applies additional purpose and offline revocation policy
  to that same path, then calls the optional application callback inside the
  certificate verification hook. Denial fails the handshake. Reading the
  outcome does not build a second path or rerun the callback.
- **Schannel:** the context exposes its [private credential](#921---schannel-session-isolation),
  target, request flags and `CtxtHandle` storage to the [SSPI transport](native-interop.md#peer-verification).
  It requests mutual authentication when configured. After SSPI negotiation,
  `verify_remote_certificate()` checks for resumption before obtaining the
  peer and running the built-in checks, rules and callback. SSPI success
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

### 9.3 - Remote identities and application callbacks

#### Application verification options

The callback is available on both adapters. The following `additional_target_hosts`,
`remote_certificate_identity`, `identity` stage and `matched_rule_index`
are planned extensions. The index will identify the first complete rule
in the captured policy, not an assigned role.

Clients must supply a valid `target_host`. For a rollover, the application
can add trusted alternatives in `additional_target_hosts`. For example,
`old.example.com` and `new.example.com` may each identify the same service.
Reject empty or malformed entries before negotiation. Alternatives affect
certificate matching only; they do not change routing, SNI or the SSPI target.
Match at least one reference identity using native DNS or IP semantics.

OpenSSL supports multiple DNS references with `X509_VERIFY_PARAM_add1_host`.
Schannel can check each candidate with `CERT_CHAIN_POLICY_SSL` on the same
Windows path. Only a name mismatch permits trying another configured name;
never retry a failed trust check. If a combination such as mixed IP and DNS
references cannot be enforced, return `not_supported` rather than dropping
names or treating an IP as a DNS name.

Both roles use the same order. With neither extension configured, the
decision is exactly the [built-in policy](#tls-peer-validation).

1. Enforce the built-in certificate policy. A failure ends verification.
   On the server, configuring either certificate extension
   requires `client_certificate_required = true`; reject inconsistent options
   before negotiation rather than silently skipping an application check.
2. If `remote_certificate_identity` is set, require one complete
   [name and pin rule](identity.md#pins-and-opensf) to match. For a named
   server rule the **same** reference name must pass native matching and
   the rule's own issuer and leaf constraints. A match on name A cannot
   satisfy a pin attached to name B. If the backend cannot identify which
   reference matched, an aggregate name verdict alone cannot satisfy such a rule.
3. If `remote_certificate_validation_callback` is set, call it with the
   public leaf and the **same validated path**. The application can implement
   its own membership or certificate rules instead of supplying a typed
   identity policy. When both are supplied, both must pass.

Unlike a .NET callback that can override `SslPolicyErrors`, this hook can
reject a verified peer but cannot rescue a failed check. `false` is a
completed denial; propagate `std::unexpected(error)` as an evaluation
failure. Never retry without the callback. Keep application denials separate
from native TLS errors and never change `chain_result::trusted`.

```cpp
// Proposed adapter code. OpenSF owns the immutable settings snapshot.
ssc::tls::ssl_server_authentication_options options;
options.client_certificate_required = true;
options.remote_certificate_identity = name_and_issuer_rules;
options.remote_certificate_validation_callback =
    [settings](const ssc::x509::certificate& peer,
               const ssc::x509::chain_result& path) -> ssc::result<bool> {
        return settings->is_allowed_cluster_peer(peer, path);
    };
```

Invoke the callback synchronously once per eligible peer authentication at
the [provider-specific point](#92---native-enforcement-and-callback-lifecycle),
without holding SSC locks. A callback can run before the handshake finishes;
it must not grant roles or release data. Cache its outcome across multiple
native hook invocations. Arguments are borrowed for the call. Capture
settings by value; different connections can overlap. Do not re-enter the
same connection. Contain exceptions at the callback boundary, record a
provider error and reject; no exception may cross a native ABI.

#### Authorization boundary

The transport must enforce native verification and the required peer checks
before admitting application data. A [health assessment](health.md) cannot
replace them: an expiration warning alone does not invalidate a peer, and
the peer's private key is never required locally.

The [OpenSF adapter](opensf.md#trust-and-authorization) can use diagnostics
for reporting. No CRL exception may reverse an SSC TLS rejection.

### 9.4 - Compatibility checks

Use the [OpenSF compatibility matrix](opensf.md#peer-verification-compatibility)
as a reference for standalone fixtures, without linking SSC to OpenSF.
Test the default path, rules alone, callback alone and both together.
Check callback timing, acceptance, denial, exceptions, repeated result reads
and no invocation after a failed certificate check or rule mismatch. Test
name rollover in both orders, SAN/CN disagreement and mismatched name/issuer
pairs. Confirm that changing options on another connection has no effect.

Test TLS 1.2 and 1.3 reconnects for one-way and mutual TLS. Verify that
every accepted connection performs fresh required checks, including after
rotation or a policy change. Test unsupported resumption controls explicitly.

**Acceptance:** Use the [portable reference cases](../../tests/dotnet/README.md#portable-tls-handshakes)
and [Windows interoperability matrix](../../tests/dotnet/README.md#windows-tls-handshakes)
to test the verification API. Compare decisions against `SslStream` **without**
a custom callback. Separately collect .NET flags using a diagnostic callback
that preserves the default decision. Compare flags for completed checks,
not exact masks across providers when one stopped early. For an untrusted
peer with a wrong name, require rejection and distinguish an incomplete
name check from a successful one. Cover one-way
TLS, required and optional client-certificate absence, an invalid presented
client certificate, a missing target host, wrong name with a trusted path,
missing issuer, unrelated root, wrong EKU, expiry and simultaneous failures.
Verify explicit policy precedence, empty custom trust, isolation of two
connections sharing a credential, and result lifetime after
connection teardown. With isolated offline fixtures, test missing revocation
evidence and an explicitly revoked leaf. Verify that a matching pin cannot
rescue a failed check and that offline evaluation makes no network requests.
