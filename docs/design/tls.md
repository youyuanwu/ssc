# TLS credentials and rotation

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.tls;` or `#include <ssc/tls.hpp>`

The optional TLS component prepares local identities for a TLS implementation.
It does not own sockets, negotiate protocols, manage sessions or decide
application roles. A service can use this component without using CMS.

## Offline certificate contexts

`ssc::tls::certificate_context` follows .NET 11's
[`SslStreamCertificateContext.Create`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStreamCertificateContext.cs).
The context is role-neutral: use the same identity for client or server
preparation. It does not select a TLS purpose or authorize a peer.

```cpp
auto context = ssc::tls::certificate_context::create(identity, candidates);

auto trust = ssc::tls::certificate_trust::create_for_x509_collection(roots);
auto custom = ssc::tls::certificate_context::create(identity, candidates, true, trust);
```

`create(target, additional_certificates, offline, trust)` returns
`ssc::result<certificate_context>`. Only `target` is required. Unlike .NET,
`offline` defaults to `true`; passing `false` returns `errc::not_supported`.
No issuer downloads, OCSP requests, revocation checks or store writes occur.
The target must have an associated private key (`crypto::key_errc::key_not_found`
otherwise). The context retains that certificate without exporting its key.

The existing [chain builder](validation.md) selects a path using the
additional certificates as untrusted candidates. Absent or empty trust uses
the provider's system sources. A nonempty trust collection replaces them.
`certificate_trust::create_for_x509_store(store)` returns a result containing
a snapshot of an open store, not a live reference. Neither factory advertises
trust in a handshake. The usual provider and aggregate chain limits apply.

Path construction errors propagate. A negative trust verdict, expiration or
a missing issuer does **not** by itself prevent context creation. The
`target_certificate()` reference and `intermediate_certificates()` span
borrow from the context. Issuers are public-only, starting with the immediate
issuer, and never include the target. A self-signed target has no issuers.

| Provider | Complete path | Partial path |
| --- | --- | --- |
| CNG | Retain the root as in .NET on Windows | Retain all selected issuers |
| OpenSSL (including Windows) | Omit the root as in .NET on Linux | Retain all selected issuers |

This is context storage, not a list to send verbatim over the wire.

## Native credentials

The [OpenSSL binding](native-interop.md) selects a client or server role and
prepares an `SSL_CTX` without exporting the key. During peer verification,
trust snapshots supply both anchors and untrusted issuer candidates. An
explicitly empty trust snapshot means no trusted peers even though local
issuer discovery uses system sources in that case.

The [Schannel binding](native-interop.md#schannel-windows) prepares an SSPI
credential using a named Software KSP key, or an outbound credential without
a client identity. Schannel selects its own outgoing chain. SSC rejects
selected intermediates missing from the Windows path rather than installing
them. Verify the negotiated peer explicitly before using the connection.

## Planned refresh

The [cryptographic provider](providers.md) comes from the identity: OpenSSL
credentials use `libssl` on Linux or Windows, and CNG credentials use
Schannel on Windows only. `certificate_provider` manages refresh, not
cryptographic backend selection. Bind it to the original backend for its
lifetime; a refresh cannot silently switch TLS implementations.

`certificate_provider::create(source, selector, policy)` loads the first
usable identity or returns an error. The source supplies a complete candidate
snapshot, for example from a [store](stores.md) or an explicitly configured
PEM certificate/key pair. A public directory scan alone cannot supply a key.

| Operation | Behavior |
| --- | --- |
| `current()` | Return a shared immutable snapshot usable for a new handshake, or an error if none remains usable. |
| `refresh()` | Re-read the source, select and prepare a replacement, then report changed, unchanged or error. |
| `on_change(callback)` | Return a move-only subscription. Notify after publication without holding provider locks. |
| `on_error(callback)` | Surface failed automatic refreshes even when a previous credential remains usable. |

## Choosing and publishing a renewal

1. Apply typed filters to candidates. Check validity time, purpose, key usage,
   matching private key and provider access. Evaluate any requested local
   identity policy. Peer verification is [a separate operation](validation.md).
2. If primary and secondary selectors are configured, use the primary while
   usable unless the caller explicitly elects to compare both sets. Prefer
   latest expiry within the eligible set; use a stable SHA-256 fingerprint
   ordering to break ties. Do not discard equal-expiry candidates on lookup.
3. When a native binding is requested, invoke its preparation hook before
   publication, including Schannel credential acquisition. Reject a failed
   preparation. Detect changes to the chain or key binding even if the leaf
   has not changed. Serialize
   refreshes so a stale scan cannot replace a newer snapshot.
4. Publish the replacement atomically for new connections. Existing connections
   retain their snapshot. Failed refreshes do not discard a still-usable
   credential. Never hand out an expired or explicitly withdrawn credential
   for a new connection.

## Monitoring

Explicit refresh works without a background thread. Optional monitoring treats
directory events, store notifications and timers as reasons to rescan, not as
proof that a complete replacement is available. Coalesce bursts, handle
atomic file replacement and retry incomplete updates with bounded backoff.
Use [certificate health](health.md) to provide expiration warnings even if
no file changes. A subscription's
destruction cancels future notifications; document in-flight callback
lifetime separately from the lifetime of credentials.

The application owns file layout, refresh scheduling policy and decisions
about active connections. OpenSF's copy operations, health reports and
`UseSecondaryIfNewer` configuration remain in its adapter.

**Acceptance:** Use a fake clock and replaceable source. Test a certificate
arriving before its key, mismatched keys, overlapping renewals, an expired
last credential and concurrent readers. Confirm that an existing connection
retains its snapshot while a new handshake sees the replacement.
