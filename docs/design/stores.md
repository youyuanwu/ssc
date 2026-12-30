# Certificate stores and search

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`certificate_store` owns a move-only store handle. `certificates()` returns
an owning `certificate_collection` snapshot, not a live view. Store mutations
only affect subsequent snapshots. A snapshot is a read-only C++ range with
`size()`, `empty()`, `at(index)` and `selected_provider()`. Memory stores
and search are implemented; persistent stores are planned.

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

The memory store holds shared immutable native certificates in insertion
order. A snapshot copies those references, not DER or decoded metadata.
It does not open a Windows store or an OpenSSL trust store. This preserves
distinct entries even when issuer, serial number and expiry coincide.
`add` reports `already_exists` for identical DER; `remove` reports `not_found`
for missing DER. Both reject a different provider with `provider_mismatch`.
Operations on a moved-from store return `invalid_state`.

| Factory | Backend | Access |
| --- | --- | --- |
| `open_memory()` | Empty process-local store on either platform | Writable |
| `open(name, location, mode)` | Windows native backend only: existing `my`, `root` or `certificate_authority` at `current_user` or `local_machine` | Read-only by default; allow explicit writes to `my` only |
| `open_directory(path, mode)` | Existing directory of public PEM/DER certificates on Linux or Windows | Initially read-only; later writes limited to SSC-managed entries |

Planned persistent stores default to `open_mode::read_only`. An explicit `read_write`
request must succeed as requested or fail. Never create missing directories,
guess a profile, map an unsupported name to another backend or modify system
trust roots. Each factory accepts a [provider context](providers.md) as a
leading argument. In a dual-provider Windows process, `native_ctx` selects
CNG and `openssl_ctx` selects OpenSSL:

```cpp
auto personal = x509::certificate_store::open(
    native_ctx, x509::store_name::my, x509::store_location::current_user);
auto directory = x509::certificate_store::open_directory(openssl_ctx, cert_dir);
```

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
