# CMS encryption and signatures

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.cms;` or `#include <ssc/cms.hpp>`

Cryptographic Message Syntax (CMS, the successor to PKCS#7) gives applications
an interoperable message format. This component corresponds to .NET's
[EnvelopedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.envelopedcms)
and [SignedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.signedcms).
It consumes [certificates](x509.md) and [key capabilities](crypto.md), not
platform handles or OpenSF configuration.

EnvelopedData is implemented. SignedData is planned. The [provider](providers.md)
bound to the certificate collection performs the operation. Collections reject
mixed backends; messages can cross providers without exchanging native handles.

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

## Signed data (planned)

Verification will use a provider context for embedded certificates and
chain validation. Use the same backend for any supplied trust material.

| Operation | Contract |
| --- | --- |
| `sign(data, signer, mode, profile)` | Produce DER `SignedData` using the signer's associated key. `attached` includes content; `detached` does not. |
| `verify(message, policy)` | Evaluate an attached signature and each signer's chain. |
| `verify_detached(message, content, policy)` | Require a detached signature over exactly the caller-supplied bytes. |

Return per-signer signature validity, [chain evaluation](validation.md) and an
overall `verified` verdict. Require at least one signer and all required
signatures and policies to pass. Embedded certificates help build paths; they
are not trust anchors. A well-formed invalid signature produces a negative
verdict. Malformed input, wrong content mode or inability to evaluate returns
an error. Never present unverified content as authenticated.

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
