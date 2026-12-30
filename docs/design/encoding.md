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
| Encrypted PKCS#8 | Planned `private_key` import/export | Require an explicit password and [export permission](keys.md). |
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

## Unencrypted private keys

`crypto::private_key::import_from_pem(text)` accepts one matching pair of
boundaries with LF or CRLF. For DER, supply the format explicitly to
`crypto::private_key::import_unencrypted_der(format, bytes)`. Both have
overloads taking a provider context first. Each import creates an ephemeral
key and keeps [private export disabled by default](keys.md#independent-policy-choices).

| PEM label | `private_key_format` | Accepted structure |
| --- | --- | --- |
| `PRIVATE KEY` | `pkcs8` | Version 0 PrivateKeyInfo, `rsaEncryption` or `id-ecPublicKey` with named P-256, no extra attributes |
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
`RSA PRIVATE KEY` or `EC PRIVATE KEY` block. The planned password overload expects
`ENCRYPTED PRIVATE KEY`. Reject multiple keys, mismatches and encrypted
input without credentials. Never prompt or retry a different format.
Use complete-consumption DER decoding for single DER objects. Bound nesting
and allocation before processing lengths. A general ASN.1 toolkit is deferred.

Expose serial numbers in big-endian order, with the original DER INTEGER
sign padding in `serial_number_bytes()` and `serial_number()` (hex). Use
`normalized_serial_number()` for unsigned magnitude comparisons. Never
truncate to a machine integer. Keep text conversion outside binary CMS operations.

## PFX limits and selection

Following [.NET Pkcs12LoaderLimits](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.pkcs12loaderlimits?view=net-11.0),
`pkcs12_loader_limits` bounds bytes, nesting, certificate and key counts,
individual and aggregate KDF iterations and MAC iterations. Use finite
defaults and [charge work incrementally](parsing.md) before each provider
operation, including work on bags inside an encrypted safe.
Reject conflicting duplicate attributes. Do not let a friendly name, storage
hint or local key ID alone establish correspondence. Verify matching public
keys. Never choose the first identity from an ambiguous collection.

Preserve the distinction between absent and empty passwords where the format
requires it. Return `limit_exceeded` for exceeded bounds and `not_supported`
when the backend cannot enforce them. Use [secure storage](core.md) for
private exports and temporary password material.

**Acceptance:** Exchange multi-certificate bundles with .NET, compare DER
sets for unordered collections and check key associations after PFX import.
Cover truncated DER, mislabeled PEM, excessive work, long serials with a high
leading bit and incorrect passwords. Test all three unencrypted key formats
as PEM and DER, combined OpenSF PEM input, and absent versus empty passwords.
