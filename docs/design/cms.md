# CMS encryption and signatures

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.cms;` or `#include <ssc/cms.hpp>`

Cryptographic Message Syntax (CMS, the successor to PKCS#7) gives applications
an interoperable message format. This component corresponds to .NET's
[EnvelopedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.envelopedcms)
and [SignedCms](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.pkcs.signedcms).
It consumes [certificates](x509.md) and [key capabilities](crypto.md), not
platform handles or OpenSF configuration.

Encryption, decryption and signing use the [provider](providers.md) bound to
the recipients, identity snapshot or signer. Reject mixed backends before
processing a message. Verification of encoded messages accepts a leading
context, e.g. `verify(ctx, message, policy)`, to select the backend that
decodes embedded certificates and validates chains. Without a context it
uses the build default. Use the same backend for any supplied trust material.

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

`cms::encrypt(data, recipients, profile)` returns owned DER bytes. Require at
least one recipient and check that each key supports the requested operation.
Fail the entire operation if a recipient cannot be included. The application
selects trusted recipients; possession of a public certificate is not proof
that its owner is the intended recipient.

`cms::decrypt` resolves recipient identifiers (issuer and serial or subject
key identifier) against an explicit snapshot. Only use corresponding key
capabilities. Never scan unrelated stores or prompt for credentials. During
rotation a service may need old decryption keys even after changing its
active TLS identity. Return plaintext in [secure storage](core.md).

Encryption alone does not authenticate a sender. Applications requiring
sender identity must also verify a signature against an explicit trust policy.

## Signed data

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
- Map named profiles to provider-supported content encryption, recipient key
  management and signature algorithms. Reject unsupported combinations. Do
  not let historical decryption requirements select defaults for new writes.
- Bound encoded size, nesting, recipient and signer counts, embedded
  certificates and decoded output. Release temporary plaintext on failure.

**Acceptance:** Exchange fixtures with .NET in both directions, including
binary data with zeros and mixed line endings, multiple recipients, rotated
keys and both signing modes. Check missing keys, modified content, an untrusted
signer and messages with no signers. Compare recovered bytes and verification
results, not randomized ciphertext or signature encodings.
