# Certificate stores and search

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`certificate_store` owns a move-only store handle. `certificates()` returns
an owning `certificate_collection` snapshot, not a live view. Store mutations
only affect subsequent snapshots. Editing a snapshot never changes the store.
Collections, memory stores, Windows system stores and search are implemented.
Portable directory stores are planned.

## Standalone collections

`certificate_collection certs;` selects the default provider. Use
`certificate_collection certs(ctx);` to select one explicitly. Copies and
search results have independent membership and share immutable certificate
handles. Iteration and `at(index)` expose const certificates so edits go
through the provider checks. As with a vector, mutations can invalidate
iterators and references. Copy a certificate to retain it across edits.

- `add(cert)` appends even a duplicate and returns its zero-based index.
- `contains(cert)` returns `result<bool>` and compares complete DER.
- `remove(cert)` removes the first matching DER or returns `store_errc::not_found`.
- `add_range(certs)` and `remove_range(certs)` accept a span, including
  another collection or the collection itself. Each input removes at most
  one match. A failed batch leaves membership and order unchanged.
- `clear()` removes every entry without changing `selected_provider()`.

Mixing providers returns `provider_mismatch` even for identical DER.

## Example: index a public certificate

```cpp
#include <expected>
#include <filesystem>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::certificate_collection>
index_certificate(const std::filesystem::path& path)
{
    auto cert = x509::certificate_loader::load_file(path);
    if (!cert) return std::unexpected(cert.error());

    auto store = x509::certificate_store::open_memory();
    if (!store) return std::unexpected(store.error());
    if (auto added = store->add(*cert); !added)
        return std::unexpected(added.error());

    auto id = cert->fingerprint(ssc::crypto::hash_algorithm::sha256);
    if (!id) return std::unexpected(id.error());
    auto snapshot = store->certificates();
    if (!snapshot) return std::unexpected(snapshot.error());
    return snapshot->find(x509::by_fingerprint{*id});
}
```

The returned matches outlive the temporary store. No system store changes.

## Opening and changing a store

Both memory store providers preserve insertion order, per-certificate parsing limits and
distinct entries even when issuer, serial number and expiry coincide.

- Windows uses a private Crypt32 `CERT_STORE_PROV_MEMORY` store. It checks
  `CERT_FIND_EXISTING` candidates against the complete DER before adding or
  removing an entry. Crypt32 copies the context on add. Only this private
  copy carries an SSC property for insertion order and limits, since native
  enumeration order is unspecified. Snapshots duplicate context references
  and remain valid after removal or store closure.
- The OpenSSL memory store uses `certificate_collection` and checks
  `contains` before adding to enforce the store's duplicate policy.
  [`X509_STORE`](https://docs.openssl.org/3.5/man3/X509_STORE_add_cert/)
  is for trusted certificates and chain validation, not search candidates.

`add` reports `store_errc::already_exists` for identical DER; `remove` reports `store_errc::not_found`
for missing DER. Both reject a different provider with `provider_mismatch`.
Operations on a moved-from store return `invalid_state`.

| Factory | Backend | Access |
| --- | --- | --- |
| `open_memory()` | Empty process-local store on either platform | Writable |
| `open(name, location, mode)` | Windows native backend only: existing `my`, `root` or `certificate_authority` at `current_user` or `local_machine` | Read-only by default; allow explicit writes to `my` only |
| `open_directory(path, mode)` (planned) | Existing directory of public PEM/DER certificates on Linux or Windows | Initially read-only; later writes limited to SSC-managed entries |

## Windows system stores

Named stores default to `open_mode::read_only`. An explicit `read_write`
request must succeed as requested or fail. Never create missing directories,
guess a profile, map an unsupported name to another backend or modify system
trust roots. Each factory accepts a [provider context](providers.md) as a
leading argument. The default overload uses the build's default provider.

```cpp
auto personal = x509::certificate_store::open(
    native_ctx, x509::store_name::my, x509::store_location::current_user);
```

Crypt32 opens `My`, `Root` or `CA` with `CERT_STORE_OPEN_EXISTING_FLAG` and
automatic resynchronization. A snapshot preserves native enumeration order,
not insertion order. SSC checks the encoded certificate against the default
limits and duplicates the native reference; it does not read memory-store
metadata from system stores. Enumeration and decoding failures propagate.
An inaccessible store is not an empty store.

`Root` and `CA` reject write requests with `store_errc::read_only` before
opening the store. For `My`, explicit writes add public DER only, without
copying native properties or replacing existing entries. A key association
returns `errc::not_supported`. Removing a certificate does not delete its
key container. Opening a missing store reports `store_errc::store_not_found`;
permission failures report `store_errc::access_denied`. OpenSSL does not
expose Windows stores, even on Windows.

## Persistent store rules

- Snapshots retain the store's backend. Reject attempts to add certificates
  from another backend; reload public DER explicitly when moving between them.
- `certificates()` reports candidate read or parsing failures. Do not present
  an inaccessible store as empty or an incomplete scan as complete.
- `add(cert)` rejects identical DER. In memory retain the associated key.
  For persistent stores reject key-bearing adds; require `import_identity`
  for explicit key persistence. Never silently drop or copy a key.
- `remove(cert)` matches exact DER, never a subject prefix. Report absence.
  Do not delete separate key containers or externally managed directory files.
- Directory writes require restricted permissions and atomic publication.
  Constrain file resolution to the store, including symlink targets. A failed
  import must not expose an incomplete identity.

## Search is not selection

`find(filter)` returns all matches in snapshot order, possibly none. Filters
own their values. Searches check arguments before scanning, even on an empty
snapshot. An invalid filter returns `invalid_argument`; a failed metadata
read fails the search rather than returning partial matches.

| Filter | Comparison |
| --- | --- |
| `by_fingerprint` | Algorithm and digest of certificate DER |
| `by_subject`, `by_issuer` | Encoded distinguished name, not display text |
| `by_common_name` | Entire subject CN attribute, ignoring ASCII case; no display-name fallback |
| `by_dns_san` | ASCII case-insensitive literal DNS entry, no wildcard expansion or CN fallback |
| `by_serial_number` | Unsigned big-endian bytes, ignoring leading zero padding; filter by issuer first for issuer-scoped lookup |
| `valid_at` | Inclusive UTC `not_before` through `not_after`; no trust or revocation check |

`find_by_thumbprint(algorithm, bytes_or_hex)` is the .NET-style alternative
to `find(by_fingerprint{digest})`. Supply an explicit SHA-2 algorithm and
the exact digest length. Hex accepts either case, without separators.
Unlike OpenSF credential selection, search never sorts by expiry or drops
equal-expiry candidates.

Search performs no network I/O. [Validation](validation.md) determines trust;
[credential selection](tls.md) chooses among renewals. Neither is implicit.

**Acceptance:** Test snapshot lifetime, duplicate adds, same-subject renewals,
equal expiry dates, removal by DER and an empty result. Exercise missing,
read-only and malformed stores in disposable directories and isolated Windows
test stores. Verify unsupported combinations fail without redirecting writes.
