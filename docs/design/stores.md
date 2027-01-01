# Certificate stores and search

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`certificate_store` owns a move-only store handle. `certificates()` returns
an owning `certificate_collection` snapshot, not a live view. Store mutations
only affect subsequent snapshots. Editing a snapshot never changes the store.
Collections, memory stores, Windows system stores, read-only directory stores
and search are implemented.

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
Unlike .NET's `X509Certificate.Equals` (issuer and serial), SSC uses exact
DER identity for membership, deduplication and removal. Two distinct
encodings with the same issuer and serial are not interchangeable.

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
| `open_directory(path, mode, limits)` | Existing directory of public PEM/DER certificates on Linux or Windows | Read-only |

## Directory stores

`certificate_store::open_directory(path)` uses the default provider.
`certificate_store::open_directory(ctx, path)` selects a provider explicitly.
The path must be a readable directory. SSC records its absolute path at open,
does not create it and rescans it for every snapshot. `read_write`, `add`
and `remove` return `store_errc::read_only`.

- Scan direct children in lexical filename order. Match `.crt`, `.pem`,
  `.cer` and `.der` without regard to ASCII case. Contents, not the suffix,
  determine PEM versus DER. Load one DER certificate or all recognized
  `CERTIFICATE` blocks in [PEM bundle](encoding.md#public-collections) order.
  Keep the first occurrence of identical DER across all files.
  `certificate::source_path()` returns that first absolute directory entry
  path (the link name, not the resolved target). Multiple certificates in
  one bundle share the same source. The path is metadata, not a stable
  file identity, a private key location or permission to reopen a file.
- Like [.NET's OpenSSL system store](interop.md#implementation-references),
  follow file symlinks, including targets outside the directory. The link's
  name determines eligibility. Skip dangling links and non-regular targets;
  never descend into subdirectories. The directory is **not** a containment
  boundary. Only use directories and links controlled by trusted writers.
- Resolve symlinks with `std::filesystem::canonical`. Only paths with
  multiple hard links need `std::filesystem::equivalent` comparisons.
  Each scan reads aliases once and charges separate copies independently.
  These checks are path-based, not atomic with opening the file; a scan is
  not a point-in-time snapshot of concurrent filesystem changes.
- Fail the snapshot on enumeration, permission, read or certificate decoding
  errors, including a candidate with no recognized certificates. Unrelated
  text and key blocks in a bundle are ignored. Missing directories return
  `store_errc::store_not_found`, unlike a successful empty scan.
- `directory_store_limits` defaults to 4,096 candidate paths (including
  aliases), 128 MiB of input, 4,096 certificates and 64 MiB of decoded DER.
  The last three budgets apply after file alias detection but before DER
  deduplication. The per-file [collection and certificate limits](encoding.md#public-collections)
  also apply. Limits may be lowered only; excess returns `ssc::errc::limit_exceeded`.

Explicit directories do not resolve OpenSF's `My` alias, open `.prv` files,
or import private keys. SSC wipes the file buffer after extracting public
certificates. Recursive discovery, key association, skip-and-report behavior
and expiration sorting belong to the [OpenSF adapter](opensf.md#store-discovery-and-selection).
Call the [identity file loaders](x509.md#loading) separately with explicit
paths. Check the resulting certificate against the selection again if files
may have changed since enumeration.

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
Enumeration does not acquire signers. Use
[`get_private_key()`](keys.md#windows-store-signers) on a selected certificate
to request a noninteractive NCrypt signer.

`Root` and `CA` reject write requests with `store_errc::read_only` before
opening the store. For `My`, `add` writes public DER only, without
copying native properties or replacing existing entries. A key association
returns `errc::not_supported`. Removing a certificate does not delete its
key container. Opening a missing store reports `store_errc::store_not_found`;
permission failures report `store_errc::access_denied`. OpenSSL does not
expose Windows stores, even on Windows.

## Install an existing Windows identity

`certificate_store::import_identity(identity)` requires a writable `My` store and an
identity backed by a [named Software KSP key](keys.md#named-windows-keys)
in the same user or machine scope. Use a self-signed certificate created with
that key, or attach the key to a public certificate:

```cpp
ssc::result<void> install(const ssc::x509::certificate& leaf, std::string_view name)
{
    using namespace ssc::x509;
    auto ctx = ssc::provider_context::create(ssc::provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    auto key = ssc::crypto::private_key::open_persisted(
        *ctx, ssc::crypto::key_storage_location::current_user, name);
    if (!key) return std::unexpected(key.error());
    auto identity = leaf.copy_with_private_key(*key);
    if (!identity) return std::unexpected(identity.error());
    auto store = certificate_store::open(*ctx, store_name::my, store_location::current_user, open_mode::read_write);
    if (!store) return std::unexpected(store.error());
    return store->import_identity(*identity);
}
```

For a renewal, `previous.get_private_key()` can supply the signer instead
of `open_persisted`. Attach it to the new public certificate with
`copy_with_private_key` before importing. This also works when .NET
installed the previous certificate and the original store is closed.

SSC reads the provider, name and scope from the live NCrypt handle, then
stages a fresh Crypt32 context from the certificate DER. It sets only
`CERT_KEY_PROV_INFO_PROP_ID`, using zero for the Software KSP legacy key
specification as [.NET does](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificateHelpers.Windows.cs).
`CERT_NCRYPT_KEY_SPEC` identifies a handle, not the legacy specification
passed to `NCryptOpenKey`. SSC reopens the named key silently to verify
its public parameters. A single `CertAddCertificateContextToStore` with
`CERT_STORE_ADD_NEW` publishes the association. A duplicate returns
`store_errc::already_exists` without upgrading, replacing or removing the
existing entry. Preparation failures discard the staged context; there is
no partial public insertion or newly created key to roll back.

The input must have an explicitly attached key. Public-only inputs and
deleted containers report `key_not_found`. Ephemeral keys (including PFX
imports), other providers' containers and directly forwarding a native
store entry report `not_supported`. A scope mismatch reports `invalid_argument`.
No private bytes are exported. Reopening the store resolves the key by name;
removal leaves the key available for other certificates.

## Persist an imported Windows identity

`store.import_identity(identity, fresh_key_name)` copies an explicitly
exportable CNG key into a **new, non-exportable** Microsoft Software KSP
container in the writable `My` store's user or machine scope. It installs
only the supplied certificate. Loading PFX or PEM alone remains ephemeral.
The source retains its original export policy; release it promptly.

```cpp
ssc::result<void> install_pfx(const ssc::provider_context& ctx,
    ssc::x509::certificate_store& store, ssc::byte_view pfx,
    std::string_view password, std::string_view fresh_key_name)
{
    auto certs = ssc::x509::certificate_loader::load_pkcs12(
        ctx, pfx, password, {}, ssc::crypto::key_export_policy::exportable);
    if (!certs) return std::unexpected(certs.error());
    for (const auto& cert : *certs) {
        if (cert.has_private_key()) return store.import_identity(cert, fresh_key_name);
    }
    return std::unexpected(ssc::error{ssc::crypto::key_errc::key_not_found, "install_pfx"});
}
```

For PEM, use `private_key::import_from_encrypted_pem` or `import_from_pem`
with `key_export_policy::exportable`, then `leaf.copy_with_private_key(key)`.
The convenience PEM identity loaders and default PFX loader produce
non-exportable sources; copying them returns `key_not_exportable`.
Use the one-argument overload for an existing named key instead.

SSC follows the [create-first CNG import procedure](https://learn.microsoft.com/en-us/windows/win32/seccng/key-import-and-export).
It sets usage and export policy on a new handle, transfers the native
BCrypt private blob in a `secure_buffer`, then finalizes the key. Named
PKCS#8 `NCryptImportKey` accepted an occupied name without an overwrite
flag in local Windows testing. Creating the container first instead returns
`key_already_present` and preserves the original key.

The [key name limits](keys.md#named-windows-keys) apply before creation.
SSC verifies the association and publishes it as above. If verification
or insertion fails (including `already_exists`), SSC calls `NCryptDeleteKey`
on the new handle, like [.NET CngKey.Delete](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/CngKey.Delete.cs).
This rollback needs no C++ allocations or reopening by name. It does not
change the checks for [explicit deletion](keys.md#delete-a-named-windows-key).
If cleanup fails, `store_errc::key_rollback_failed` reports the cleanup
operation and native status. Inspect the destination before retrying.
Key creation and certificate insertion are not a crash-safe transaction.
Use a fresh name for each installation and do not reuse it concurrently.

## Persistent store rules

- Snapshots retain the store's backend. Reject attempts to add certificates
  from another backend; reload public DER explicitly when moving between them.
- `certificates()` reports candidate read or parsing failures. Do not present
  an inaccessible store as empty or an incomplete scan as complete.
- `add(cert)` rejects identical DER. In memory retain the associated key.
  The Crypt32 memory store inserts public DER and keeps certificates with
  key associations or source paths in a separate in-process table indexed by
  insertion order, never as a pointer in a context property.
  Removing an entry releases the store's reference; snapshots keep
  their own references. Adding the public copy later does not restore the key.
  For persistent stores reject key-bearing adds; require `import_identity`
  for an existing association or an explicit copy. Never silently drop or copy a key.
- `remove(cert)` matches exact DER, never a subject prefix. Report absence.
  Do not delete separate key containers or externally managed directory files.
- Future directory writes require restricted permissions and atomic publication.
  Constrain file resolution to the store, including symlink targets. A failed
  import must not expose an incomplete identity.

## Search is not selection

`find(filter)` returns all matches in snapshot order, possibly none. Filters
own their values. Searches check arguments before scanning, even on an empty
snapshot. Invalid filters return `invalid_argument`. Metadata errors normally
fail the search rather than returning partial matches.

For `by_common_name` only, `certificate_errc::invalid_encoding` while reading
a candidate's subject means no match for that candidate. This follows the
[.NET 11 X.500 decoder](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X500NameEncoder.cs#L75)
for nonempty name searches, without adopting substring matching. Direct
`subject_name()` access still reports the error. Other failures propagate:
in particular `by_dns_san` distinguishes an absent SAN from a malformed one.
This rule does not apply to certificate loading, hostname checks or trust.

| Filter | Comparison |
| --- | --- |
| `by_fingerprint` | Algorithm and digest of certificate DER |
| `by_subject`, `by_issuer` | Encoded distinguished name, not display text |
| `by_common_name` | Entire subject CN attribute, ignoring ASCII case; no display-name fallback |
| `by_dns_san` | ASCII case-insensitive literal DNS entry, no wildcard expansion or CN fallback |
| `by_serial_number` | Unsigned big-endian bytes, ignoring leading zero padding; filter by issuer first for issuer-scoped lookup |
| `valid_at` | Inclusive UTC `not_before` through `not_after`; no trust or revocation check |

`find_by_thumbprint(algorithm, bytes_or_hex)` is the .NET-style alternative
to `find(by_fingerprint{digest})`. Supply an explicit SHA-2 algorithm.
Odd-length or non-hex text is invalid. Well-formed input of the wrong
digest length returns an empty collection with the original provider.
Hex accepts either case, without separators.
For existing SHA-1 identifiers use the separate
[`find_by_legacy_sha1_thumbprint`](identity.md#identifiers) lookup.
Search never sorts by expiry. [TLS selection](tls.md#selecting-credentials)
ranks prepared credentials separately and retains equal-expiry candidates.

Search performs no network I/O. [Validation](validation.md) determines trust;
[credential selection](tls.md) chooses among renewals. Neither is implicit.

**Acceptance:** Test snapshot lifetime, duplicate adds, same-subject renewals,
equal expiry dates, removal by DER and an empty result. Exercise missing,
read-only and malformed stores in disposable directories and isolated Windows
test stores. Verify unsupported combinations fail without redirecting writes.
