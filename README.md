# SSC

SSC is a standalone C++23 library for certificates, cryptography and TLS
credentials. Named modules and traditional headers expose the same API.

**Standalone v1 is feature-complete.** The public API is frozen for v1.
Remaining work focuses on fixes, validation and documentation, not new
features. See the [v1 scope and known limitations](docs/design/api-parity.md#standalone-v1-status)
before choosing a provider or deployment configuration.

## Components

| Module | Header | Functionality |
| --- | --- | --- |
| `ssc.core` | `<ssc/core.hpp>` | Results and errors, move-only secret storage, erasure, fixed-time comparison and OS random bytes |
| `ssc.crypto` | `<ssc/crypto.hpp>` | Provider selection, one-shot and incremental SHA-256/384/512, HMAC-SHA256/512, ephemeral RSA and EC keys, named Windows keys, encrypted and plain PKCS#8, signatures, public key inspection, SPKI export and fingerprints |
| `ssc.x509` | `<ssc/x509.hpp>` | Self-signed certificates, public DER/PEM certificates, private key association, names, validity, serials, version, signature OID, SHA-2 fingerprints, legacy SHA-1 lookup, raw and typed extensions, PEM and PKCS#7 collections, single-identity PFX, memory, directory and Windows system stores, typed searches |
| `ssc.cms` | `<ssc/cms.hpp>` | Multi-recipient RSA-OAEP SHA-256/AES-256-CBC EnvelopedData and single-signer attached or detached SignedData |
| `ssc.tls` | `<ssc/tls.hpp>` | Offline certificate contexts, ranked selection, credential rotation, authentication options and peer validation results |
| `ssc.tls.openssl` | `<ssc/tls/openssl.hpp>` | OpenSSL credentials, connection-scoped verification and peer diagnostics on Linux and Windows |
| `ssc.tls.schannel` | `<ssc/tls/schannel.hpp>` | Windows SSPI credentials, connection-scoped verification and peer diagnostics |

[Offline chain validation](docs/design/validation.md) supports system trust,
custom roots and application policies. [Hostname matching](docs/design/identity.md#names)
is a separate certificate operation. SSC can [build and sign](#sign-a-certificate-revocation-list),
[inspect and verify CRLs](#inspect-a-certificate-revocation-list)
or use them for [offline revocation checks](docs/design/revocation.md).
See [intentional differences from .NET and OpenSF](docs/design/api-parity.md#intentional-differences)
for certificate identity, lookup, store mutation and signing semantics.

## Handle errors

All components return `ssc::result<T>` (`std::expected<T, ssc::error>`).
Compare `error.code` directly with a domain enum, not just its integer value:

```cpp
#include <system_error>
import ssc.x509;

bool is_duplicate(const ssc::error& failure)
{
    return failure.code == ssc::x509::store_errc::already_exists;
}
```

`code.message()` describes the failure. `operation`, `source` and `native_code`
retain the operation and provider diagnostics. See [error domains](docs/design/core.md#results-and-types)
for the enum names and migration from the original single `ssc::errc`.

## Inspect a certificate

Link `ssc::x509_modules` for the module or `ssc::x509` for the header.

```cpp
#include <filesystem>
import ssc.x509;

int main()
{
    auto cert = ssc::x509::certificate_loader::load_file("server.pem");
    if (!cert) return 1;
    auto fingerprint = cert->fingerprint(ssc::crypto::hash_algorithm::sha256);
    if (!fingerprint) return 2;
    auto san = cert->get_extension<ssc::x509::subject_alternative_name>();
    if (!san) return 3;  // Malformed or duplicate extension.
    if (!*san) return 4; // Absent extension.
    return (*san)->value.dns_names.empty() ? 5 : 0;
}
```

Copies share an immutable native certificate. Metadata, extensions and PEM
export return owning `ssc::result<T>` values on demand. Use `find_extension(oid)`
or `get_extension<T>()` for one extension and `extensions()` for a snapshot
of all entries. Loading does not
check trust, verify signatures, install a certificate or import a key.
See [certificate limits and ownership](docs/design/x509.md).

`subject()` and `issuer()` return display strings; use `subject_name()` and
`issuer_name()` for structured X.500 names. `serial_number()` returns
uppercase hex, `serial_number_bytes()` includes the ASN.1 sign byte, and
`normalized_serial_number()` returns the unsigned magnitude. `raw_data()`
borrows DER from the certificate; `export_der()` makes an owning copy.

## Validate a chain

`ssc::x509::chain::build(leaf)` defaults to the leaf provider's system trust:
the current user's Windows chain engine for CNG, or OpenSSL's default CA
file and directories. Only use trusted CA directories: ordinary PEM files
as well as hashed links can supply roots. OpenSSL on Windows does not use the Windows root store.
Use `extra_store` to supply untrusted intermediates in either mode.

To replace system trust and require the server authentication purpose:

```cpp
#include <expected>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::chain_result> evaluate(const ssc::provider_context& ctx,
    const x509::certificate& leaf, const x509::certificate& issuer, const x509::certificate& root)
{
    x509::chain_policy policy(ctx);
    policy.trust_mode = x509::chain_trust_mode::custom_root_trust;
    policy.application_policy = {x509::enhanced_key_usage::server_auth};
    if (auto added = policy.custom_trust_store.add(root); !added) return std::unexpected(added.error());
    if (auto added = policy.extra_store.add(issuer); !added) return std::unexpected(added.error());
    return x509::chain::build(leaf, policy);
}
```

Check `result->trusted` after checking the operation succeeded. `elements`
contains public certificates in leaf-first order, including on rejected paths.
`verification_time` defaults to the current time. An empty custom trust store
trusts nothing in custom mode. Supplying custom roots in system mode is an
error. `application_policy` is empty by default. Use `client_auth` instead
for client certificates, or supply numeric OIDs. All requested purposes
must be allowed by the chain. Check the hostname separately.

Revocation defaults to `no_check`. To check the leaf and intermediate in
the example, set these before building the chain:

```cpp
policy.revocation_mode = x509::revocation_mode::offline;
policy.revocation_flag = x509::revocation_flag::exclude_root; // default scope
policy.crls = {issuer_crl, root_crl};
```

Only supplied CRLs are used. There are no downloads or cache lookups for
revocation. Inspect `elements[i].revocation` for the outcome at each depth.
Missing or unusable evidence for a required issued certificate prevents trust.
See [scope and trusted-root behavior](docs/design/revocation.md#offline-evaluation).

To inspect advertised locations without retrieving anything, use
`cert.get_extension<x509::authority_information_access>()` and
`cert.get_extension<x509::crl_distribution_points>()`. See
[reading and issuing discovery extensions](docs/design/extensions.md#discovery-extensions).

## Prepare a local TLS certificate context

Link `ssc::tls_modules` for `import ssc.tls;` or `ssc::tls` for the header.
Neither requires CMS or a TLS protocol library.

```cpp
import ssc.tls;

ssc::result<ssc::tls::certificate_context> prepare(
    const ssc::x509::certificate& identity,
    const ssc::x509::certificate_collection& candidates)
{
    return ssc::tls::certificate_context::create(identity, candidates);
}
```

The context retains `target_certificate()` with its private key and exposes
`intermediate_certificates()` as a borrowed, issuer-first span. Supply issuer
candidates in any order. CNG retains the root; OpenSSL omits it on complete
paths, including on Windows. Both keep the last issuer of a partial path.
Like .NET's `SslStreamCertificateContext`, this prepares a local identity,
**not a trust verdict**. An expired or untrusted identity can still produce
a context. See [offline construction and custom trust](docs/design/tls.md).
Handshakes remain the transport's responsibility.

## Select a TLS identity from overlapping renewals

Filter the store first, then select using the intended native binding. For
example, with an OpenSSL-backed `store`:

```cpp
import ssc.tls.openssl;

auto matches = store.certificates().value()
    .find(ssc::x509::by_dns_san{"service.example.com"}).value();
ssc::tls::selection_policy policy;
policy.usage = ssc::tls::role::server;
auto selected = ssc::tls::certificate_selector::select<ssc::tls::openssl::binding>(
    matches, policy).value();
```

Inspect `selected.errors` for failed input indices and native diagnostics.
If `selected.candidates` is empty, there is no usable identity. Otherwise
`selected.candidates.front().credentials` is the already-prepared binding
for the latest-expiring usable certificate. Keep it alive for its connections.
For Windows CNG, import `ssc.tls.schannel` and select `ssc::tls::schannel::binding`.
This [stateless selection](docs/design/tls.md#selecting-credentials) does not
watch stores or replace active connections.

## Refresh TLS credentials

Supply a loader that returns a fresh set of matching identities on every
call. For example, with an open Windows certificate store:

```cpp
#include <expected>
#include <utility>
import ssc.tls.schannel;

using provider = ssc::tls::certificate_provider<ssc::tls::schannel::binding>;
auto load = [&store]() -> ssc::result<ssc::tls::certificate_inputs> {
    auto all = store.certificates();
    if (!all) return std::unexpected(all.error());
    auto matches = all->find(ssc::x509::by_dns_san{"service.example.com"});
    if (!matches) return std::unexpected(matches.error());
    return ssc::tls::certificate_inputs{std::move(*matches)};
};
auto server = provider::create(load, ssc::tls::role::server).value();
auto active = server.current().value(); // Retain for this connection.
auto handle = active->credentials.native_handle();
```

Creation and refresh rank all matches but stop at the first successful
native acquisition. `server.selection_errors()` reports only the failures
encountered along the way. Use the stateless selector for exhaustive results.

Keep the captured store alive. Schedule `server.refresh()` from your own
timer or watcher and check its result. For change notifications, call
`server.refresh_with_snapshot()` instead: when `status` is `replaced`,
`active` is the exact snapshot published by that scan. SSC does not start
threads or coalesce events. See [caller-driven monitoring](docs/design/tls.md#caller-driven-monitoring).

New connections take a fresh `current()`; existing ones keep their own
snapshot. A failed or empty scan does not withdraw an unexpired credential.
Use `withdraw()` to stop new use explicitly.

## Bind an identity to OpenSSL

Build with `SSC_ENABLE_OPENSSL=ON` and `SSC_ENABLE_TLS_OPENSSL=ON`. The
OpenSSL development presets enable both. For an installed package:

```cmake
find_package(ssc CONFIG REQUIRED COMPONENTS modules tls_openssl)
target_link_libraries(app PRIVATE ssc::tls_openssl_modules)
```

For headers, omit `modules` and link `ssc::tls_openssl`. Include
`<openssl/ssl.h>` for native calls. With a prepared OpenSSL certificate context:

```cpp
auto binding = ssc::tls::openssl::binding::prepare(context, ssc::tls::role::client);
if (!binding) return 1;
ssc::tls::ssl_client_authentication_options options{"service.test"};
auto connection = binding->begin_verification(options);
if (!connection) return 2;
if (!negotiate(connection->native_handle())) return 3; // Application supplies handshake I/O.
auto peer = connection->verify_remote_certificate();
if (!peer || !peer->accepted) return 4;
```

Keep the binding alive and borrow the connection's `SSL*` for I/O only.
Supply the expected DNS name or IP independently of the peer; SNI is
separate. For a server binding use `ssl_server_authentication_options{true}`
to require mutual TLS. The default server does not request a client certificate.
Check both handshake success and `accepted`, not just the absence of TLS
errors. Both adapters check `target_host` and any `additional_target_hosts`
and report all matching indices. Alternatives do not change routing or SNI.

**Callback migration:** `remote_certificate_validation_callback` now takes
one borrowed `peer_validation_context`, not a certificate and chain pair.
Validation always runs. Installing a callback makes it responsible for the
final certificate policy decision, including errors and absent certificates.
Leave it unset for the default policy. See the [migration example](docs/design/validation.md#application-verification-options).

See [verification options and results](docs/design/validation.md#connection-lifecycle)
and the [raw `SSL_CTX` alternative](docs/design/native-interop.md#peer-verification).

## Bind credentials to Windows Schannel

Enable `SSC_ENABLE_CNG=ON` and `SSC_ENABLE_TLS_SCHANNEL=ON`. Request the
installed `tls_schannel` component and link `ssc::tls_schannel` for headers,
or request `modules tls_schannel` and link `ssc::tls_schannel_modules`.

```cpp
import ssc.tls.schannel;

auto client = ssc::tls::schannel::binding::prepare_client(); // no client certificate
if (!client) return 1;
auto connection = client->begin_verification(ssc::tls::ssl_client_authentication_options{"service.test"});
if (!connection) return 2;
if (!negotiate_sspi(*connection)) return 3; // Application supplies SSPI token I/O.
auto peer = connection->verify_remote_certificate();
if (!peer || !peer->accepted) return 4;
```

Use the [connection's SSPI inputs](docs/design/native-interop.md#peer-verification),
not the binding's raw handle. **SSPI negotiation is not peer verification.**
For a server, use `binding::prepare(context, role::server)` and
`ssl_server_authentication_options`. Set `client_certificate_required` for mutual TLS.
Local identities require a named Software KSP key. SSC never installs
intermediates; selected intermediates must already be available to Windows.
The opt-in [Windows handshake checker](tests/dotnet/README.md#windows-tls-handshakes)
compares both TLS directions with .NET `SslStream` using disposable CurrentUser keys.

## Match a hostname

Use the expected DNS name or IP address from the caller, not a name read
from the peer certificate. Require **both** a trusted path with the appropriate
purpose and a positive name match.

```cpp
auto match = leaf.matches_hostname("api.example.org", true, false);
if (!match) return std::unexpected(match.error());
return path.trusted && *match;
```

Like .NET, `matches_hostname(hostname, allow_wildcards, allow_common_name)`
defaults both switches to `true`. The example allows single-label DNS
wildcards but requires a subject alternative name (SAN). Without that last
`false`, a missing SAN of the requested type permits a literal common-name
match, including for IP addresses. See [matching rules](docs/design/identity.md#names).

## Inspect a certificate revocation list

```cpp
import std;
import ssc.x509;

ssc::result<bool> check_crl_signature(const ssc::provider_context& ctx,
    const std::filesystem::path& path, const ssc::x509::certificate& issuer)
{
    auto list = ssc::x509::certificate_revocation_list::load_file(ctx, path);
    if (!list) return std::unexpected(list.error());
    return list->verify_signature(issuer);
}
```

Load one full, direct CRL from DER or `X509 CRL` PEM. `entries()` exposes
the serial bytes, UTC revocation time and optional reason for each entry.
Pass the exact bytes from `certificate::serial_number_bytes()` to `find`.
A valid signature alone does not establish trust, freshness or coverage.
A missing serial is **not** proof that the certificate is good. See
[CRL inspection and limits](docs/design/revocation.md#crl-objects-and-verification).

## Sign a certificate revocation list

```cpp
#include <chrono>
#include <expected>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::certificate_revocation_list> revoke(
    const x509::certificate& ca, const x509::certificate& leaf,
    std::chrono::sys_seconds now, ssc::crypto::signature_scheme scheme)
{
    x509::certificate_revocation_list_builder builder;
    auto added = builder.add_entry(leaf, now, x509::revocation_reason::key_compromise);
    if (!added) return std::unexpected(added.error());
    return builder.build(ca, 1, now + std::chrono::hours{24}, scheme, now);
}
```

This example creates the first full list for a CA. For subsequent lists,
retain all applicable entries and increment the number. The CA must have
an associated private key. `build` returns a signed snapshot; later edits
do not change it. Use `export_der()` or `export_pem()` for publication.
See [builder validation and limits](docs/design/revocation.md#building-and-signing).

## Inspect a certificate's public key

```cpp
import std;
import ssc.x509;

ssc::result<ssc::crypto::digest> public_key_pin(const ssc::x509::certificate& cert)
{
    auto key = cert.public_key();
    if (!key) return std::unexpected(key.error());
    return key->spki_fingerprint(ssc::crypto::hash_algorithm::sha256);
}
```

The key outlives the certificate wrapper. `algorithm()` returns the subject
key's dotted OID, not the issuer's signature algorithm. `key_size()` reports
RSA or EC bits. `encoded_key_value()` and `encoded_parameters()` return
the [individual fields](docs/design/crypto.md#certificate-public-keys) corresponding to
.NET `PublicKey.EncodedKeyValue` and `PublicKey.EncodedParameters`.
`export_subject_public_key_info()` returns owning DER bytes;
`export_subject_public_key_info_pem()` returns a `PUBLIC KEY` PEM result.
The pin covers the full SubjectPublicKeyInfo (SPKI), including parameters.
It stays the same across renewals that reuse the same SPKI. It does not
establish trust.

## Sign and verify a message

```cpp
import std;
import ssc.crypto;

ssc::result<bool> sign_and_verify(ssc::byte_view message)
{
    using namespace ssc::crypto;
    constexpr auto scheme = signature_scheme::ecdsa_p256_sha256;
    auto signer = private_key::generate_ec(ec_curve::nist_p256);
    if (!signer) return std::unexpected(signer.error());
    auto key = signer->public_key();
    if (!key) return std::unexpected(key.error());
    auto signature = signer->sign(scheme, message);
    if (!signature) return std::unexpected(signature.error());
    return key->verify(scheme, message, *signature);
}
```

For RSA, use `private_key::generate_rsa(3072)` and
`signature_scheme::rsa_pss_sha256` or `signature_scheme::rsa_pkcs1_sha256`.
Both factories accept a provider context
as the first argument. Private keys are move-only and ephemeral by default. Their public
keys do not retain the private handle. Supply the original message, not a
digest. Check the **contained boolean** after checking `result`: `false`
means the signature did not verify. See [signature profiles](docs/design/crypto.md#signature-profiles).

On Windows, use [named Software KSP keys](docs/design/keys.md#named-windows-keys)
to create a non-exportable RSA or P-256 key once and reopen it by name.
This requires an explicit CNG context and user or machine scope. Closing
the key does not delete it, and creating it does not install a certificate.
Only a key explicitly created or reopened by name can call
[`delete_persisted()`](docs/design/keys.md#delete-a-named-windows-key).
Release shared references first and check that no other identity needs the key.
Use a fresh container name for each rotation: Windows does not make the
identity check and deletion atomic.

## Create a self-signed certificate

```cpp
import std;
import ssc.x509;

ssc::result<ssc::x509::certificate> make_server_identity()
{
    using namespace std::chrono;
    using namespace ssc::x509;
    auto key = ssc::crypto::private_key::generate_rsa(2048);
    if (!key) return std::unexpected(key.error());
    auto request = certificate_request::create("CN=service.example, O=SSC", *key,
        ssc::crypto::signature_scheme::rsa_pkcs1_sha256);
    if (!request) return std::unexpected(request.error());
    subject_alternative_name names;
    names.dns_names = {"service.example"};
    if (auto result = request->add_extension(names, false); !result)
        return std::unexpected(result.error());
    if (auto result = request->add_extension(enhanced_key_usage{{"1.3.6.1.5.5.7.3.1"}}, false); !result)
        return std::unexpected(result.error());
    auto now = floor<seconds>(system_clock::now());
    return request->create_self_signed(now - minutes{5}, now + days{30});
}
```

The request retains the signer. Each call returns a new v3 certificate with
a fresh serial and the matching key, without installing or trusting it.
See [self-signing](docs/design/issuance.md) for EC, extensions and CA roots.

## Load an existing PEM identity

Use `certificate_loader::load_pem` for separate blocks or
`certificate_loader::load_combined_pem` for one certificate and one
unencrypted key in either order. SSC verifies that the key matches,
keeps it ephemeral and disables private export by default.

For files, `certificate_loader::load_pem_file("identity.pem")` reads a
combined identity. `load_pem_file("server.crt", "server.prv")` reads two
explicit PEM paths. SSC never guesses a companion filename. Use
`load_encrypted_pem_file(cert_path, password, key_path)` for an encrypted
key. Omit `key_path` or pass the same file twice for a combined identity.
`source_path()` identifies
the certificate file, not the private key. [File limits and discovery](docs/design/stores.md#directory-stores)
also distinguish public directory snapshots from identity loads.

```cpp
import std;
import ssc.x509;

ssc::result<ssc::x509::certificate> load_identity(
    std::string_view cert_pem, const ssc::secure_string& key_pem)
{
    return ssc::x509::certificate_loader::load_pem(cert_pem, key_pem.view());
}

ssc::result<ssc::x509::certificate> load_identity(const ssc::secure_string& combined)
{
    return ssc::x509::certificate_loader::load_combined_pem(combined.view());
}
```

For a key alone use `private_key::import_from_pem(text)` or
`private_key::import_unencrypted_der(format, bytes)` in `ssc::crypto`.
Both accept PKCS#8, RSA PKCS#1 and EC SEC1. The caller owns the input and
must protect it. SSC never prompts for a password or tries another format.
For legacy writers, `export_unencrypted_pkcs8()` returns DER and
`export_unencrypted_pkcs8_pem()` returns `PRIVATE KEY` PEM. Both return a
wipe-on-destruction `secure_buffer` and require `key_export_policy::exportable`
at generation or import. Do not log the output or copy it to ordinary strings.
See [key formats and limits](docs/design/encoding.md#unencrypted-private-keys).

## Exchange encrypted PKCS#8

Use `certificate_loader::load_encrypted_pem(cert_pem, key_pem, password)`
or `load_combined_encrypted_pem(text, password)` for a matching identity.
For a key alone, pass the exact password bytes and choose the iteration
count explicitly on export:

```cpp
import std;
import ssc.crypto;

ssc::result<ssc::secure_buffer> protect_key(
    const ssc::crypto::private_key& exportable_key, const ssc::secure_string& password)
{
    auto bytes = std::as_bytes(std::span(password.view()));
    return exportable_key.export_encrypted_pkcs8_pem(bytes, 600'000);
}
```

`private_key::import_from_encrypted_pem(text, password)` defaults to a
non-exportable key. The [encrypted PKCS#8 profile](docs/design/encoding.md#encrypted-pkcs8)
uses PBKDF2-HMAC-SHA256 and AES-256-CBC. Protect the file's integrity separately:
CBC encryption does not authenticate it.

## Exchange a PKCS#12 / PFX identity

Use `certificate_loader::load_pkcs12` for DER bytes or `load_pkcs12_file`
for a binary file. The collection contains exactly one RSA or P-256 identity
and any additional public certificates. Look for `has_private_key()` rather
than assuming a particular order. Import is ephemeral and non-exportable by
default. No certificate is installed or trusted.

```cpp
import std;
import ssc.x509;

ssc::result<ssc::secure_buffer> change_password(ssc::byte_view pfx,
    std::string_view current_password, std::string_view new_password)
{
    auto bundle = ssc::x509::certificate_loader::load_pkcs12(pfx, current_password,
        {}, ssc::crypto::key_export_policy::exportable);
    if (!bundle) return std::unexpected(bundle.error());
    return bundle->export_pkcs12(new_password);
}
```

Use `identity.export_pkcs12(password)` for the identity alone. Passwords
are explicit UTF-8 strings without embedded NULs. An empty password is
supported for interoperability, not secrecy. Use .NET's
`Pkcs12ExportPbeParameters.Pbes2Aes256Sha256`; legacy PFX profiles are
not supported. See [PFX limits and selection](docs/design/encoding.md#pfx-limits-and-selection).

## Save an identity to a new file

Use an explicitly exportable key and an existing, trusted directory.
The [file writers](docs/design/encoding.md#identity-files) publish a
complete, owner-restricted file without replacing an existing destination.

```cpp
auto pfx = bundle.export_pkcs12_file(pfx_path, password);
if (!pfx) return std::unexpected(pfx.error());
return identity.export_encrypted_pem_file(pem_path, password_bytes, 100000);
```

Call `identity.export_pkcs12_file` instead of the collection method to omit
extra certificates. The PEM file contains one certificate followed by its
encrypted PKCS#8 private key. Load it with `load_encrypted_pem_file`.
Passwords must be supplied explicitly. An empty password provides no secrecy.
Neither operation installs a certificate or changes the source identity.

## Attach a matching private key

After an issuer returns a certificate for an SSC-generated public key, attach
the original private key on the same provider:

```cpp
import std;
import ssc.x509;

ssc::result<ssc::x509::certificate> bind_identity(
    ssc::byte_view issued_der, const ssc::crypto::private_key& signer,
    const ssc::provider_context& ctx)
{
    auto cert = ssc::x509::certificate_loader::load(ctx, issued_der);
    if (!cert) return std::unexpected(cert.error());
    return cert->copy_with_private_key(signer);
}
```

The source certificate is unchanged. The returned certificate and its
`get_private_key()` result each retain the signer independently. Memory stores
preserve the association; DER, PEM and PKCS#7 exports contain public data only.
On Windows, `has_private_key()` detects a native association without opening
the key. `get_private_key()` can acquire an existing NCrypt signer silently,
without private export. A property alone does not guarantee access. Legacy
CryptoAPI keys are not supported. See [key ownership](docs/design/keys.md#windows-store-signers).

## Collections and memory stores

Use `certificate_collection` directly for an ordered list of certificates.
Construct it with the default provider or pass a `provider_context`. `add`
returns the insertion index and allows duplicates. `remove` removes the first
exact DER match. `add_range`, `remove_range`, `contains`, `clear` and the
typed searches work on standalone collections and store snapshots alike.

A memory store rejects duplicates. Editing a collection returned by
`certificates()` does not change the store.

```cpp
import std;
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::certificate_collection> find_server(const x509::certificate& cert)
{
    auto ctx = ssc::provider_context::create(cert.selected_provider());
    if (!ctx) return std::unexpected(ctx.error());
    auto store = x509::certificate_store::open_memory(*ctx);
    if (!store) return std::unexpected(store.error());
    if (auto added = store->add(cert); !added) return std::unexpected(added.error());
    auto snapshot = store->certificates();
    if (!snapshot) return std::unexpected(snapshot.error());
    return snapshot->find(x509::by_dns_san{"server.example.org"});
}
```

Matches outlive the store. Search returns all matches in insertion order,
including an empty collection for no matches. DNS search compares literal
SAN entries; it does not validate a hostname or establish trust. See
[stores and search](docs/design/stores.md) for other filters and `find_by_thumbprint`.

## Exchange public certificate collections

```cpp
import std;
import ssc.x509;

ssc::result<ssc::bytes> pem_to_pkcs7(std::string_view pem)
{
    ssc::x509::certificate_collection certs;
    if (auto status = certs.import_from_pem(pem); !status)
        return std::unexpected(status.error());
    return certs.export_pkcs7();
}
```

Like .NET, `import_from_pem` appends recognized `CERTIFICATE` blocks in
order, ignores unrelated text and labels, and leaves the collection unchanged
on error. No recognized blocks means no additions. Use `certificate_loader::load`
when you need exactly one certificate instead.

`load_pem_bundle` and `load_pkcs7` return new collections from bytes.
`export_certificate_pems` writes an ordered PEM bundle; `export_pkcs7` and
`export_pkcs7_pem` write a certificates-only collection with the certificate
set in canonical DER order, not a signed message.
See [collection formats and limits](docs/design/encoding.md#public-collections).

## Read a certificate directory

```cpp
import std;
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::certificate_collection> read_directory(const std::filesystem::path& path)
{
    auto store = x509::certificate_store::open_directory(path);
    if (!store) return std::unexpected(store.error());
    return store->certificates();
}
```

Both providers rescan the directory on each `certificates()` call. Each
`.pem`, `.crt`, `.cer` or `.der` file can contain a single DER certificate
or a PEM bundle. SSC reads the public certificates in a combined PEM file
without importing its key. File aliases are processed once per snapshot.
The scan is read-only and nonrecursive. **File symlinks can point outside
the directory**, so use a directory whose contents you control. See
[directory stores](docs/design/stores.md#directory-stores) for limits and error handling.

## Open a Windows certificate store

```cpp
import std;
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<x509::certificate_collection> personal_certificates()
{
    auto store = x509::certificate_store::open(
        x509::store_name::my, x509::store_location::current_user);
    if (!store) return std::unexpected(store.error());
    return store->certificates();
}
```

The Windows-native provider opens existing `My`, `Root` and `CA` stores at
`current_user` or `local_machine`. Access is read-only unless you explicitly
request `open_mode::read_write` for `My`. Snapshots follow Windows enumeration
order and outlive the store. OpenSSL returns `ssc::errc::not_supported` rather
than switching providers. See the [optional .NET store comparison](docs/design/interop.md#windows-system-stores).

Use [import_identity](docs/design/stores.md#install-an-existing-windows-identity)
on a writable `My` store for a certificate backed by an existing named
Software KSP key in the same scope. This installs the certificate and a key
reference, not a copy of the private key. To [persist a PFX or PEM identity](docs/design/stores.md#persist-an-imported-windows-identity),
use `store.import_identity(identity, fresh_key_name)` with an explicitly
exportable source. The new key is non-exportable. `add` still accepts only
public certificates in system stores. Removing a certificate leaves its key intact.

## Encrypt binary CMS content

Link `ssc::cms_modules` for `import ssc.cms;` or `ssc::cms` for the header.
Use trusted public certificates for encryption and an explicit collection
of identities with private keys for decryption.

```cpp
import std;
import ssc.cms;

ssc::result<ssc::secure_buffer> round_trip(ssc::byte_view input,
    const ssc::x509::certificate_collection& recipients,
    const ssc::x509::certificate_collection& identities)
{
    auto message = ssc::cms::encrypt(input, recipients,
        ssc::cms::encryption_profile::rsa_oaep_sha256_aes256_cbc);
    if (!message) return std::unexpected(message.error());
    return ssc::cms::decrypt(*message, identities);
}
```

This [EnvelopedCms profile](docs/design/cms.md) requires explicit RSA-OAEP
SHA-256 in .NET. It does not read legacy RSA PKCS#1 v1.5 envelopes.
**CBC does not authenticate content or sender.** Require an independently
authenticated message before decrypting untrusted input.

## Sign binary CMS content

```cpp
import std;
import ssc.cms;

ssc::result<ssc::cms::signature_check> round_trip(
    const ssc::provider_context& ctx, ssc::byte_view data, const ssc::x509::certificate& identity)
{
    auto message = ssc::cms::sign(data, identity, ssc::cms::signature_mode::attached,
        ssc::crypto::signature_scheme::rsa_pss_sha256);
    if (!message) return std::unexpected(message.error());
    return ssc::cms::check_signature(ctx, *message);
}
```

Check `signature_valid` and independently establish trust in `signer` before
using `content`. A successful call alone does not mean the signature is valid.
For detached messages use `check_detached_signature(ctx, message, data)`.
See [SignedData](docs/design/cms.md#signed-data) for the .NET profile and limits.

## Windows development

The Windows-native backend requires Windows 10 or Windows Server 2016 or
newer. Use an x64 Visual Studio developer shell with MSVC, CMake 4.5+ and Ninja
1.11+. `windows-dev` enables CNG and system OpenSSL (3 or newer). Use
`windows-cng` for a build without OpenSSL or `windows-openssl` for OpenSSL
only. Ensure the OpenSSL runtime DLL is visible to the loader.

```powershell
cmake --preset windows-dev
cmake --build build\windows-dev --parallel 2
ctest --test-dir build\windows-dev --output-on-failure --no-tests=error
cmake --install build\windows-dev --prefix "$PWD\build\install"
```

On Linux use the `linux-dev` preset with Clang, matching `clang-scan-deps`,
libc++ and the system OpenSSL development package. The test configuration
uses Clang/libc++ 20 with CMake 4.5 or newer. Replace the build directory
above with `build/linux-dev`.

Presets enable the bext-ut tests. All unit tests use `import boost.ut;`.
Only test builds fetch the pinned
dependency when neither `Boost::ut_module` nor `Boost::ut` is supplied.
For offline builds point `FETCHCONTENT_SOURCE_DIR_UT` at a local checkout.
Without a preset, tests are off by default.

## Check against .NET

With tests enabled and the .NET 11 SDK installed, run the optional
[comparison target](docs/design/interop.md) from an x64 developer shell:

```powershell
cmake --build build\windows-dev --target ssc_dotnet_check --parallel 2
```

It compares public fixtures, custom-root chains and TLS certificate contexts
and exchanges PFX identities, CMS envelopes and signatures with each enabled
provider. The [checker README](tests/dotnet/README.md) explains the runner,
native probe and exchange protocol. Rerun individual suites
with `--suite`, for example:

```powershell
dotnet run --project tests\dotnet -- build\windows-dev\tests\ssc_dotnet_probe.exe --suite pkcs12
```

The checker restores `System.Security.Cryptography.Pkcs`. Neither .NET
nor the checker is needed to build, install or consume SSC.

## Building the implementation

SSC always builds with C++23 modules. Core, crypto, X.509, CMS and TLS import `std`
and their public APIs internally. [Internal modules](docs/design/modules.md#private-implementation-units)
own the shared key types, PEM and DER codecs, file access and provider
contracts. Private `ssc.native.windows` and `ssc.native.openssl` modules
compile the SDK headers once per library build. Neither is installed or
required by consumers. Building SSC requires
CMake 4.5+, Ninja and a C++23 toolchain with `import std;` support.
These requirements also apply to `add_subdirectory` builds, even if the
parent uses SSC through headers. CMake discovers the standard library
modules during compiler detection.

The public interfaces wrap the same headers used by non-module consumers.
Neither installed consumption path below requires `import std;` or private
modules.

## Consume the installed package

Pass `-DCMAKE_PREFIX_PATH=<install-prefix>` to CMake. For an application
using `#include <ssc/crypto.hpp>`, link the ordinary compiled target.
No module scanner or `import std;` support is required in the application:

```cmake
find_package(ssc CONFIG REQUIRED)
target_link_libraries(app PRIVATE ssc::crypto)
set_property(TARGET app PROPERTY CXX_SCAN_FOR_MODULES OFF)
```

For a module consumer:

```cmake
find_package(ssc CONFIG REQUIRED COMPONENTS modules)
target_link_libraries(app PRIVATE ssc::crypto_modules)
set_property(TARGET app PROPERTY CXX_SCAN_FOR_MODULES ON)
```

```cpp
#include <span>
#include <string_view>
import ssc.crypto;

int main()
{
    auto ctx = ssc::provider_context::create();
    if (!ctx) return 1;
    auto data = std::as_bytes(std::span(std::string_view{"abc"}));
    auto digest = ssc::crypto::hash(*ctx, ssc::crypto::hash_algorithm::sha256, data);
    return digest ? 0 : 2;
}
```

For headers, replace the import with `#include <ssc/crypto.hpp>`. Both
styles use the same compiled library and require a compatible compiler ABI,
standard library and runtime. The same targets are available through
`add_subdirectory`. See [consumer tests](tests/consumer).

`provider_context::create()` prefers CNG when built, otherwise OpenSSL.
Pass `ssc::provider::openssl` or `ssc::provider::cng` to request a specific
backend. Unsupported selections return `ssc::errc::not_supported`; native
algorithm resources are acquired when starting an operation. No fallback
occurs. `hasher::finish()` consumes the stream. `finish_and_reset()` returns
the digest and starts a new message with the same provider and algorithm.
