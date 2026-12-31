# CMS encryption and signatures

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.cms;` or `#include <ssc/cms.hpp>`

Cryptographic Message Syntax (CMS, the successor to PKCS#7) gives applications
an interoperable message format. This component corresponds to .NET's
[EnvelopedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.envelopedcms)
and [SignedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.signedcms).
It consumes [certificates](x509.md) and [key capabilities](crypto.md), not
platform handles or OpenSF configuration.

The [provider](providers.md) bound to the certificate collection or signer
performs encryption, decryption or signing. Verification uses an explicit
provider context. Messages can cross providers without exchanging native handles.

## Enveloped data

```cpp
import ssc.cms;

namespace cms = ssc::cms;
namespace x509 = ssc::x509;

ssc::result<ssc::secure_buffer> decrypt_config(
    ssc::byte_view envelope_der, const x509::certificate_collection& identities)
{
    return cms::decrypt(envelope_der, identities);
}
```

`cms::encrypt(data, recipients, profile)` returns owned DER bytes. The only
profile is `cms::encryption_profile::rsa_oaep_sha256_aes256_cbc`. Use
`new CmsRecipient(id, cert, RSAEncryptionPadding.OaepSHA256)` in .NET with
the default `EnvelopedCms` AES-256-CBC cipher. Both the OAEP hash and MGF1
hash must be SHA-256 with the default empty label. RSA PKCS#1 v1.5 transport,
OAEP SHA-1, other ciphers and mixed-profile envelopes are rejected, not
retried. This restriction concerns key transport, not certificate signatures.

Each recipient needs an RSA-2048, RSA-3072 or RSA-4096 certificate permitting
key encipherment if KeyUsage is present. One invalid recipient fails the
entire encryption. The fourth argument defaults to
`cms::recipient_identifier::issuer_and_serial_number`. Select
`cms::recipient_identifier::subject_key_identifier` to use an existing SKI
extension on every certificate. SSC does not derive a missing SKI. The
application selects trusted recipients; SSC does not validate chains here.

`cms::decrypt` matches exact issuer DER and serial bytes or SKI bytes against
an explicit snapshot. It skips public-only certificates and opens only
matching keys. It does not search other stores, prompt or require private
export. During rotation keep previous decryption identities in the snapshot.
Windows NCrypt keys require decryption permission, not signing permission.
An unreadable identifier or unavailable key does not prevent a later match.
If no identity works, SSC reports the first matching key's operational error,
otherwise `decryption_failed` for rejected encrypted data. When there was no
match, an identifier lookup error takes precedence over `recipient_not_found`.
Operational errors retain their provider and native status.

Both encoders borrow native certificate handles from the collection rather
than decoding the certificates again. A fixed-depth
[reader](../../src/cms/decode.cpp) checks every recipient and the content
profile before accessing any private key. Only attached `id-data` is
accepted, without originator fields or attributes. The limits are 16 MiB
of plaintext, 24 MiB encoded, 64 recipients, 64 KiB per identifier field,
4,096 supplied identities and 64 key attempts. For empty data, SSC accepts
both a padded block and Windows .NET's present zero-length encrypted field;
even the latter requires successful key unwrapping. Missing content is invalid.

The [recipient selector](../../src/cms/recipients.cpp) controls which keys
are attempted, independently of the native message implementation:

- [OpenSSL](../../src/openssl/openssl_cms.cpp) decodes the envelope once and
  unwraps only the selected `CMS_RecipientInfo`. Its CMS cipher BIO reads into
  a [secure buffer](core.md); SSC checks the final cipher status before
  returning plaintext. Empty Windows content stops after key unwrapping.
- [Windows](../../src/windows/crypt32_cms.cpp) uses Crypt32 for encoding and
  BCrypt for AES. RSA operations use BCrypt for ephemeral keys or
  `NCryptDecrypt` for acquired keys. `CryptMsgControl` does not accept BCrypt
  keys or expose the per-operation `NCRYPT_SILENT_FLAG` needed for cached
  handles. SSC keeps unwrapped Windows content keys in secure buffers.

**CBC does not authenticate the message or sender.** Never rely on successful
decryption as an integrity check. Authenticate untrusted messages separately
before decryption and do not expose decryption diagnostics to remote callers.

## Signed data

| Operation | Contract |
| --- | --- |
| `sign(data, signer, mode, scheme)` | Use the associated private key. `signature_mode::attached` includes content; `detached` omits it. |
| `check_signature(ctx, message)` | Check the signature over attached bytes. Return an owned copy of the content only for a valid signature. |
| `check_detached_signature(ctx, message, content)` | Require detached encoding and verify exactly the supplied bytes. Return no content copy. |

These checks correspond to `SignedCms.CheckSignature(verifySignatureOnly: true)`.
**They do not establish trust.** A completed `signature_check` reports
`signature_valid`, `scheme` and the embedded public `signer`. A changed
payload or bad signature returns `signature_valid == false`, not an error.
Wrong mode, missing or mismatched signer, unsupported profile, malformed
framing and operational failures return errors. Do not authorize a sender
from the embedded certificate alone. The signature covers the content,
not the certificate or signer identifier. Check the verdict and apply a
separate trust policy, such as an independently configured certificate pin.
[Custom-root chain evaluation](validation.md) is a separate operation on `signer`.

Use `SignedCms` with `id-data`, a single `CmsSigner`, issuer and serial number,
`X509IncludeOption.EndCertOnly` and no attributes. SSC requires exactly one
embedded certificate and compares its encoded issuer and full serial. No
external store lookup, extra certificates, CRLs or countersignatures.
Like .NET, signing rejects empty input. The limits are 16 MiB of content,
24 MiB encoded, 64 KiB per identifier field and the default
[certificate limits](x509.md). If KeyUsage is present, SSC signing requires
digital signature or non-repudiation. Signature-only checks do not evaluate
KeyUsage, validity dates or certificate signatures.

| `crypto::signature_scheme` | .NET `CmsSigner` |
| --- | --- |
| `rsa_pkcs1_sha256` | Ordinary RSA default; **not** RSA key transport |
| `rsa_pss_sha256` | `SignaturePadding = RSASignaturePadding.Pss`; MGF1 SHA-256, 32-byte salt |
| `ecdsa_p256_sha256` | P-256 ECDSA signer with SHA-256 |

[OpenSSL](../../src/openssl/openssl_cms.cpp) uses `CMS_sign`, `CMS_add1_signer`
and `CMS_final` with binary content and no attributes. [Windows](../../src/windows/crypt32_signed.cpp)
uses Crypt32 to encode the signer, content and outer message around a BCrypt
or silent NCrypt signature. `CryptSignMessage` cannot consume an ephemeral
BCrypt key. SSC encodes the `SignerInfo` fields separately because the
Windows Server 2025 `CMS_SIGNER_INFO` encoder can drop RSA-PSS parameters.
ECDSA uses an OID without NULL parameters. No private export is needed.
The [bounded reader](../../src/cms/decode_signed.cpp)
checks both provider output and incoming DER. Without signed attributes the
signed bytes are exactly the content, so both backends reuse the existing
provider-backed public key verifier and its negative-verdict semantics.

## Interoperability boundary

- Accept binary input without newline conversion, Unicode conversion or
  null termination. Keep DER as the primary format and Base64 as an explicit
  encoding step. The [OpenSF adapter](opensf.md) handles legacy text formats.
- Reject unsupported combinations. Legacy OpenSF envelopes require a
  [separate migration decision](opensf.md#encrypted-and-signed-data), not
  an implicit fallback.
- Bound encoded size, nesting, recipient and signer counts, embedded
  certificates and decoded output. Release temporary plaintext on failure.

**Acceptance:** Exchange fixtures with .NET in both directions, including
binary data with zeros and mixed line endings, multiple recipients, rotated
keys and both signing modes. Check missing keys, modified content, an untrusted
signer and messages with no signers. Compare recovered bytes and verification
results, not randomized ciphertext or signature encodings.
