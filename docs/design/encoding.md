# Encoding and certificate interchange

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

Choose the format by operation, not filename. Separate public certificate
data, private key material and signed or encrypted messages. A successful
decode says nothing about trust.

| Format | Proposed operation | Behavior |
| --- | --- | --- |
| DER / PEM certificate | `load`, `export_der`, `export_pem` | One public certificate. Preserve original DER for fingerprinting. |
| PEM certificate bundle | `load_pem_bundle`, `import_from_pem`, `export_certificate_pems` | Preserve input order and duplicates, export public certificates only. |
| PKCS#7 certificate collection | `load_pkcs7`, `export_pkcs7`, `export_pkcs7_pem` | Certificates-only SignedData; no assertion of signature or chain order. |
| SPKI | `export_subject_public_key_info`, `export_subject_public_key_info_pem` | Original public algorithm, parameters and key material. Standalone import is planned. |
| Encrypted PKCS#8 | `import_encrypted_pkcs8`, `import_from_encrypted_pem`, `export_encrypted_pkcs8`, `export_encrypted_pkcs8_pem` | Require explicit password bytes and [export permission](keys.md) for export. |
| Unencrypted PKCS#8, PKCS#1 RSA or SEC1 EC | `import_from_pem`, `import_unencrypted_der` | Accept PEM or format-tagged DER. Legacy plain export is PKCS#8 only. |
| PKCS#10 | [Signing requests](issuance.md) | Verify the CSR signature; do not inherit its requested privileges. |
| PKCS#12 / PFX | `load_pkcs12`, `export_pkcs12` | Preserve certificate/key associations and intermediate certificates. |
| CMS messages | [Signed and enveloped data](cms.md) | Process binary content, not a certificate bundle. |

Keep certificate collection codecs in `ssc.x509`; they use the underlying
provider directly, not the higher-level `ssc.cms` target. Match .NET's
[ExportCertificatePems](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2collection.exportcertificatepems?view=net-11.0)
and [ExportPkcs7Pem](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2collection.exportpkcs7pem?view=net-11.0)
for public collection exchange.

`load_file` and [directory scans](stores.md#directory-stores) skip one leading
UTF-8 byte order mark (BOM) on PEM files, like .NET's `ImportFromPemFile`.
The marker counts toward the file and aggregate input limits. This does not
allow a BOM before binary DER or change in-memory parsing: callers supplying
text directly are responsible for decoding their files.

## Public collections

`certificate_loader::load_pem_bundle(bytes)` returns a new collection.
`certificate_collection::import_from_pem(text)` appends to an existing one
using its bound provider. Both follow .NET's `ImportFromPem` selection rules:
ignore surrounding text, unrelated labels (including key blocks) and invalid
Base64 candidates. A recognized `CERTIFICATE` block must contain one valid
DER certificate. A failure leaves the destination unchanged. No matching
blocks is a successful empty import. `export_certificate_pems()` separates
certificates with one LF and adds no final newline.

For UTF-8 text, SSC applies .NET 11's final-character exception in UTF-16
code units: a single trailing `!` or `é` is permitted, but two characters
or one supplementary character are not. The overall input bound applies
even to ignored text. Only valid Base64 candidates are charged against the
per-certificate limits. SSC rejects negative serial numbers even where
Windows .NET accepts them.

`certificate_loader::load_pkcs7(bytes)` accepts a single DER object or
`PKCS7` PEM block. SSC checks the certificates-only SignedData envelope
before handing each original certificate slice to the selected native decoder.
Only version 1, empty digest and signer sets, absent or empty data and
ordinary X.509 certificates are supported. CRLs, signed messages, other
certificate choices and trailing data are rejected. The empty collection
is supported. `export_pkcs7()` returns DER and `export_pkcs7_pem()` returns
PEM. Providers may emit an unsorted certificate set. SSC orders the original
complete certificate encodings lexicographically inside the native envelope
without changing the collection or dropping duplicates. Import accepts
unsorted sets from .NET and other producers. Set order is not chain order.

`certificate_collection_limits` allows callers to lower the default 64 MiB
input and 4,096 certificate limits. `per_certificate` applies the usual
[single-object limits](parsing.md) to each member. Exports enforce the
default count and encoded size ceilings. Neither format imports keys or
establishes trust.

## Encrypted PKCS#8

`private_key::import_encrypted_pkcs8(password, der)` and
`private_key::import_from_encrypted_pem(text, password)` accept exactly one
EncryptedPrivateKeyInfo or `ENCRYPTED PRIVATE KEY` block. Both have
context-first overloads and an optional final `key_export_policy`, defaulting
to `non_exportable`. Passwords are borrowed `byte_view` values, like .NET's
byte-span overloads: no normalization, terminator or implicit conversion.
Use UTF-8 bytes to match .NET text passwords. An explicit empty span is a
password; embedded NULs are significant. Never prompt or try a plain key.

`export_encrypted_pkcs8(password, iterations)` and
`export_encrypted_pkcs8_pem(password, iterations)` require an exportable key
and return `secure_buffer`. Like [.NET PbeParameters](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/Common/src/System/Security/Cryptography/PbeParameters.cs),
the caller supplies a positive count. SSC additionally caps import and export
at **1,000,000**. Choose a suitable count for new files (for example 600,000);
acceptance of lower counts for interchange is not a recommendation.

The only profile is PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC.
Export generates a fresh 16-byte salt and IV. Import requires an explicit
SHA-256 PRF, at least eight salt bytes, a 16-byte IV, and a 32-byte derived
key if the optional length is present. SSC checks the profile, iteration
count and complete framing before derivation. The 16 KiB DER and 32 KiB
PEM limits include the envelope. Decrypted bytes pass through the same
PKCS#8 checks as plain input. Wrong passwords and invalid decrypted encodings
report `key_errc::key_decryption_failed`; CBC provides no authentication.
Do not use successful import as proof of origin or integrity.

OpenSSL builds the encrypted structure with `PKCS5_pbe2_set_iv` and
`PKCS8_set0_pbe`. Windows uses Crypt32 encoding and BCrypt. Both providers
derive and decrypt natively into secure storage using the checked parameters.
`load_encrypted_pem` and `load_combined_encrypted_pem` apply the same
certificate matching, single-identity limits and non-exportable defaults
as their plain counterparts.

## Unencrypted private keys

`crypto::private_key::import_from_pem(text)` accepts one matching pair of
boundaries with LF or CRLF. For DER, supply the format explicitly to
`crypto::private_key::import_unencrypted_der(format, bytes)`. Both have
overloads taking a provider context first. Each import creates an ephemeral
key and keeps [private export disabled by default](keys.md#independent-policy-choices).

| PEM label | `private_key_format` | Accepted structure |
| --- | --- | --- |
| `PRIVATE KEY` | `pkcs8` | Version 0 PrivateKeyInfo, `rsaEncryption` or `id-ecPublicKey` with named P-256. The only accepted attribute is the single digitalSignature KeyUsage emitted by Windows .NET for EC signing keys. |
| `RSA PRIVATE KEY` | `rsa_pkcs1` | Version 0 two-prime RSA, 2048, 3072 or 4096 bits |
| `EC PRIVATE KEY` | `ec_sec1` | Version 1, named P-256, 32-byte scalar, optional uncompressed public point. The outer PKCS#8 parameters can supply the curve. |

Limits are 32 KiB of PEM including boundaries and 16 KiB of DER. SSC checks
the fixed structure and consumes the complete input, including the inner
object in PKCS#8, before native import. Malformed framing returns
`key_errc::invalid_key_encoding`; oversized inputs return `ssc::errc::limit_exceeded`.
Native Base64 decoders read the original body, including whitespace, without
an intermediate compact copy. SSC uses `secure_buffer` for decoded private
bytes, Crypt32 scratch storage and private exports. Callers remain responsible
for the original input. OpenSSL uses `d2i_PKCS8_PRIV_KEY_INFO` and
`EVP_PKCS82PKEY` for PKCS#8, `d2i_PrivateKey` for legacy inputs, and EVP
pairwise validation. Windows uses `CryptDecodeObjectEx` for PKCS#8, PKCS#1
and SEC1. BCrypt imports the ephemeral key and derives the P-256 public
point; SSC checks it against any supplied point.

Use `certificate_loader::load_combined_pem(text)` for a single identity.
Both block orders are accepted, separated by a newline. The input must
contain exactly one certificate and one unencrypted key, with no other
objects or non-whitespace text. `certificate_limits::max_input_bytes`
applies to the whole input, and the individual key and certificate limits
still apply. As with `load_pem(cert_pem, key_pem)`, the result is ephemeral
and non-exportable. Public bundle loaders continue to ignore key blocks.

`export_unencrypted_pkcs8_pem()` writes `PRIVATE KEY` with 64-column Base64,
LF line breaks, no final newline and no trailing NUL in the returned bytes.
It uses the same [export policy](keys.md#independent-policy-choices) as DER.

## Parsing and output

Model PEM helpers on `PemEncoding`: enumerate labeled blocks, validate
matching boundaries and decode Base64 with explicit size limits. Accept LF
and CRLF. Require the expected label and reject unexpected extra objects in
single-object loaders. Do not silently consume an adjacent key block.
`load_pem(cert_pem, key_pem)` explicitly accepts a `PRIVATE KEY`,
`RSA PRIVATE KEY` or `EC PRIVATE KEY` block. `load_encrypted_pem` expects
`ENCRYPTED PRIVATE KEY`. Reject multiple keys, mismatches and encrypted
input without credentials. Never prompt or retry a different format.
Use complete-consumption DER decoding for single DER objects. Bound nesting
and allocation before processing lengths. A general ASN.1 toolkit is deferred.

Expose serial numbers in big-endian order, with the original DER INTEGER
sign padding in `serial_number_bytes()` and `serial_number()` (hex). Use
`normalized_serial_number()` for unsigned magnitude comparisons. Never
truncate to a machine integer. Keep text conversion outside binary CMS operations.

## PFX limits and selection

`certificate_loader::load_pkcs12` and `load_pkcs12_file` return a
`certificate_collection`. Accept one password-protected PKCS#8 key and one
matching X.509 certificate, plus optional public certificates. The loader
requires a v3 DER PFX with a SHA-256 MAC. Safes can be `data` or
`encryptedData`; encrypted safes and keys use PBES2 with PBKDF2-HMAC-SHA256
and AES-256-CBC. Reject unencrypted key bags, nested safe-contents bags,
TripleDES, SHA-1 and missing integrity protection. Do not retry other profiles.

The password is a required UTF-8 `std::string_view` of at most 4,096 bytes.
Empty is supported; embedded NULs are rejected because the native writers
use terminated strings. This is not the binary password API of PKCS#8.
For an empty password only, accept both the empty and null PKCS#12 MAC
encodings, as in .NET. Crypt32 handles this internally. OpenSSL tries the
null encoding only after an empty-password MAC mismatch, never on a
provider error. This does not retry key or safe decryption.

`pkcs12_loader_limits` follows [.NET's defaults](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/Common/src/System/Security/Cryptography/X509Certificates/Pkcs12LoaderLimits.cs)
for certificates and derivation work, with a narrower single-key profile.
Callers can lower, not raise, the limits:

| Resource | Maximum |
| --- | ---: |
| Input or output | 16 MiB |
| Certificates / shrouded keys | 200 / 1 |
| Safes / bag attributes | 16 / 1,024 |
| DER depth / elements per decoded structure | 32 / 16,384 |
| MAC iterations per attempt | 300,000 (at most two attempts for an empty password, one otherwise) |
| Individual / total PBKDF2 iterations | 300,000 / 1,000,000 |
| Salt | 1,024 bytes |

The [reader](../../src/x509/pkcs12_decode.cpp) applies the MAC limit before
verification, then [charges work incrementally](parsing.md) across all safes
and keys, even for shrouded keys inside encrypted safes. Per-certificate
limits apply separately. Wrong MAC passwords and MAC mismatches report
`pkcs12_integrity_failed`. After MAC verification and successful decryption,
key import preserves errors such as `unsupported_curve`. Standalone encrypted
PKCS#8 still uses its generic decryption error. A repeated attribute OID or
more than one value for an attribute on a bag reports `limit_exceeded`.
Empty attribute sets such as the Microsoft machine-key marker are ignored.
Friendly names, local key IDs and storage hints do not establish identity.
The provider compares public keys; no match fails with `key_mismatch`,
multiple matching certificates with `ambiguous_identity`. No partial result
is returned. Chain validation and [Windows identity installation](stores.md#persist-an-imported-windows-identity)
are separate operations.

`export_pkcs12(password)` on a certificate exports only its identity. On
a collection it requires exactly one key-bearing entry and includes the
public entries. Both require an explicitly exportable key and return a
`secure_buffer`. [OpenSSL](../../src/openssl/openssl_pkcs12.cpp) uses
`PKCS12_create` with AES-256-CBC and 100,000 iterations for both PBKDF2
and the MAC. [Windows](../../src/windows/crypt32_pkcs12.cpp) uses
`PFXExportCertStoreEx` with `AES256-SHA256`, encrypted certificates and
system-selected iteration counts. The writer verifies the MAC, profile and
bounds and decrypts certificate safes to compare the exact DER including
duplicate counts, without reloading the certificates or unwrapping the key.
Do not rely on ordering, bag metadata or randomized encodings.

## Identity files

`certificate::export_pkcs12_file(path, password)` and the corresponding
collection method publish the same bounded PFX profile as `export_pkcs12`.
Use the collection to include public intermediates. Both accept an explicit
UTF-8 password, including `""` for the OpenSF CoreFX use case.

`certificate::export_encrypted_pem_file(path, password_bytes, iterations)`
combines `export_pem()` and `export_encrypted_pkcs8_pem()` with a single LF.
It accepts binary passwords and the existing [iteration limits](#encrypted-pkcs8).
Read it with `load_encrypted_pem_file` or .NET `CreateFromEncryptedPemFile`
for UTF-8 text passwords. An empty password is not protection, and encrypted
PKCS#8 does not authenticate the file. Never fall back to an unencrypted key.

These are SSC file conveniences around .NET-style exports, not an implicit
`X509Store.Add`. They require an exportable source and an explicit file
path in an existing trusted directory. No parent directories are created.
The [writer](../../src/x509/identity_file.cpp) encodes before opening a
randomly named sibling, flushes it and publishes without replacement.
An occupied filename reports `store_errc::already_exists`. On failure
before publication it attempts to remove its staging file and reports
cleanup failures. Atomic publication is not a guarantee against power loss
or staging files left by process termination.

- [Linux](../../src/linux/linux_identity_file.cpp) verifies ownership and mode `0600` on the opened file. Creation and
  `renameat2(RENAME_NOREPLACE)` use the same open directory descriptor.
  The final parent component cannot be a symlink.
- [Windows](../../src/windows/windows_identity_file.cpp) requires persistent ACL support. A protected DACL grants full
  access only to OWNER RIGHTS. Rename and failure cleanup use the original
  file handle. The writer accepts extended drive and UNC paths and applies
  the extended prefix independently to long destination and staging paths.
  Alternate data streams are not destinations.

**Acceptance:** Exchange multi-certificate bundles with .NET, compare DER
sets for unordered collections and check key associations after PFX import.
Cover truncated DER, mislabeled PEM, excessive work, long serials with a high
leading bit and incorrect passwords. Test all three unencrypted key formats
as PEM and DER, combined OpenSF PEM input, and absent versus empty passwords.
