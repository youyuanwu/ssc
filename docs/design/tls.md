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

## Selecting credentials

`certificate_selector::select<Binding>(identities, policy)` returns
`result<selection_result<Binding>>`. Import the corresponding [native
adapter](native-interop.md) and specify `openssl::binding` or
`schannel::binding`. Selecting never loads the other TLS implementation.

1. Use [typed searches](stores.md#search-is-not-selection) to supply only
   identities that match the application selector. This is the collection
   to which all returned zero-based indices refer. Search order is unchanged.
2. `selection_policy::usage` defaults to `role::server`. Set `role::client`
   to select a client identity. `verification_time` defaults to the current
   UTC second, sampled once per call. Like OpenSF credential acquisition,
   require `not_before <= time < not_after`, unlike the inclusive `valid_at`
   search. Out-of-window certificates are filtered without a key operation.
3. Sort by descending expiration, then ascending SHA-256 of certificate DER.
   Keep duplicates in input order. This deterministic tie-break is SSC policy,
   not a default `SslStream` behavior.
4. For each remaining identity, build an offline context using the policy's
   `additional_certificates` and optional `trust`. Check application purpose
   on the selected path without requiring a trusted local chain. Attempt real
   native credential acquisition, including the adapter's key usage, private
   key and issuer requirements. A private-key association alone is insufficient.
5. `candidates` contains the successful `{index, identity, credentials}` entries
   in rank order. Each move-only entry retains its prepared binding. Inspect
   `errors` for `{index, reason}` for each context or acquisition failure,
   including absent, inaccessible and mismatched keys. Continue to the next
   candidate even when the preferred renewal failed. No usable identity is
   a successful empty list, not permission to use an anonymous credential.

Invalid policy, nonempty collections from the wrong provider, aggregate
limits and failures reading ranking metadata fail the call. The input
identity collection has a 4,096-certificate, 64 MiB DER budget; issuer
candidates and trust share a separate budget of the same size. Filter
before selection because every successful candidate owns native resources.
Selection does not publish, monitor, install or delete anything. The caller
remains responsible for [peer verification](native-interop.md#peer-verification).

## Explicit refresh

`certificate_provider<Binding>::create(load, usage[, clock])` returns a
move-only provider or an error if the first load cannot prepare a credential.
The binding type and local TLS role are fixed. This is SSC's equivalent of
OpenSF's credential reload, not a built-in `SslStream` operation.

The loader is a callable returning `result<certificate_inputs>`: a fresh,
filtered `identities` collection, optional `additional_certificates` and
optional peer `trust`. Read a [store](stores.md) or reload an explicit
PEM certificate/key pair. A public directory scan alone cannot supply a key.
Return a source error on an incomplete read. Keep captured objects alive
and do not call either refresh method or `withdraw()` recursively from the loader.
The optional clock returns UTC `sys_seconds` and must support concurrent
calls. By default the provider uses the system clock.

| Operation | Behavior |
| --- | --- |
| `current()` | Return a shared, immutable `credential_snapshot<Binding>` holding `identity` and `credentials`. Reject a withdrawn or out-of-window identity with `store_errc::not_found`. |
| `refresh()` | Re-read and prepare. Return `refresh_status::replaced`, `refresh_status::unchanged` or an error. |
| `refresh_with_snapshot()` | Perform the same scan and return `result<refresh_result>`. On success, `status` and the non-null `active` snapshot describe the same publication decision. An unchanged scan returns the existing shared object. |
| `selection_errors()` | Copy failures from attempted candidates in rank order, indexed by the loader's original collection. A completed selection updates these diagnostics even if the chosen credential expires before publication. Loader or ranking errors leave them unchanged. |
| `withdraw()` | Clear the active snapshot for new handshakes. Does not revoke existing sessions, delete a key or prevent a subsequent successful refresh. |

## Choosing and publishing a renewal

1. On creation and each refresh, validate and rank the full source snapshot
   using the [same rules as stateless selection](#selecting-credentials).
   Try candidates in order, continuing past context or native acquisition
   failures. **Stop at the first successfully prepared binding.** Lower-ranked
   identities get no context, native credential or diagnostic. For example,
   if the newest renewal lacks a key and the next works, only the renewal's
   error is reported. Use `certificate_selector::select` to prepare every
   usable binding and collect all candidate failures instead. The OpenSF
   adapter decides when to include secondary matches.
2. Compare the preferred prepared identity, not the input order or a native
   pointer. Compare the leaf DER, source path, ordered issuers and explicit
   trust (absent and empty differ). Schannel also compares the named key's
   scope and container. OpenSSL compares key export policy and the ordered
   SHA-256 fingerprints of system trust certificates loaded into the binding.
   Reimporting the same matching key with the same policy does not cause churn.
3. Recheck validity after preparation. If the choice has expired, fail the
   refresh rather than trying a certificate that expires no later.
   Publish a changed snapshot atomically
   for new connections. An unchanged refresh retains the same shared object.
   Refreshes and withdrawal are serialized. A reader takes a shared reference
   under a short lock without waiting for store reads or credential preparation.
4. Failed refreshes preserve the last snapshot. No current matches returns
   `store_errc::not_found`; if every acquisition fails, return the first
   ranked failure. Empty input is not an explicit withdrawal. `current()`
   checks the validity window on every call, but does not rescan the source
   or recheck external key permissions. Retain the snapshot through native
   connection teardown. [Peer verification](native-interop.md) is still required.

## Caller-driven monitoring

SSC starts no timer, watcher or worker thread and stores no notification
callback. The application schedules a synchronous scan on its own worker,
for example from OpenSF's certificate monitor timer. Use `refresh()` when
only the status matters. To notify consumers about a particular replacement,
use `refresh_with_snapshot()` **instead**, not a second scan or a later
`current()` lookup:

```cpp
auto on_rescan = [&] {
    auto update = provider.refresh_with_snapshot();
    if (!update) {
        report_failure(update.error());
        return;
    }
    if (update->status == ssc::tls::refresh_status::replaced) {
        notify_change(update->active);
    }
};
```

`report_failure` and `notify_change` belong to the application and run after
the provider releases its locks. Copy the shared snapshot for deferred
delivery. It identifies that scan's generation even if a later refresh or
withdrawal wins before delivery. It is not proof that the identity is still
current: call `current()` for each new connection.

Treat file and store events as requests to rescan, not proof of a complete
renewal. The provider serializes calls but does not drop or combine them.
The caller can coalesce a burst into one pending rescan while a scan is
running, retry incomplete updates with bounded backoff, and use periodic
checks for missed events and validity changes. Serialize notification
delivery if order matters. Cancel triggers and drain outstanding calls
before destroying the provider or objects captured by its loader and clock.
File copying, [health reporting](health.md), decisions about live connections
and OpenSF's `UseSecondaryIfNewer` policy stay outside SSC.

The [OpenSSL tests](../../tests/TlsOpenSSL.Test.cpp) use a replaceable
source and a fake clock to exercise incomplete renewals, expiry, concurrent
readers and live connections. [Schannel tests](../../tests/TlsSchannel.Test.cpp)
exercise failed acquisition and changed peer trust on the same identity.
