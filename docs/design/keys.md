# Key ownership, storage and external signing

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.crypto;` or `#include <ssc/crypto.hpp>`

Use `ssc.crypto` for key operations and `ssc.x509` for certificate association.
An opaque `private_key` is a move-only capability. It can retain a reference
to a provider-owned object without ever exposing the private bytes.
The implemented [signature profiles](crypto.md#signature-profiles) support
ephemeral generation, [encrypted PKCS#8](encoding.md#encrypted-pkcs8) and [plain key interchange](encoding.md#unencrypted-private-keys),
public key derivation, signing, verification and certificate association.
The Windows provider also supports [named keys](#named-windows-keys) and
[persisting an exportable identity](stores.md#persist-an-imported-windows-identity).
External signing is planned.

## Attaching an existing key

`certificate::copy_with_private_key(key)` returns `ssc::result<certificate>`,
following [.NET CopyWithPrivateKey](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.rsacertificateextensions.copywithprivatekey?view=net-11.0).
The source certificate is unchanged. Verify the backend, key algorithm and
public key correspondence. Reject a mismatched key or a certificate already
holding a key. The new value retains an independent provider reference, not
a borrowed pointer or a serialized copy. It has the same DER and fingerprint.

`get_private_key()` returns a fresh move-only wrapper sharing the native
signer. It remains usable after the original key, certificate and store are
destroyed. Copying a certificate keeps its association; extracting the public
key or reloading a public encoding does not. Matching compares public key
parameters, not certificate thumbprints or display names. OpenSSL uses
`EVP_PKEY_eq`; CNG imports the public SPKI and compares public-only key
blobs. Neither backend exports private bytes or signs a test message.

Like .NET's `ECDsaCertificateExtensions`, reject an EC key marked for key
agreement without any of digital signature, non-repudiation, certificate
signing or CRL signing. Absent key usage does not prevent association. This
check neither verifies the certificate's signature nor establishes trust.

| Condition | Error |
| --- | --- |
| No associated key on acquisition | `crypto::key_errc::key_not_found` |
| Already associated on attachment | `crypto::key_errc::key_already_present` |
| Different providers | `ssc::errc::provider_mismatch` |
| Wrong algorithm or EC usage | `crypto::key_errc::incompatible_key` |
| Different public key parameters | `crypto::key_errc::key_mismatch` |
| Named NCrypt key not found | `crypto::key_errc::key_not_found` with the Crypt32 or NCrypt status |
| Native provider or access error | `ssc::errc::provider_failure` with operation, source and native status |
| Legacy CryptoAPI signer | `ssc::errc::not_supported` |

This also covers OpenSF's `CryptoUtility::CreateCertFromKey` use case without
requiring a Windows key container on Linux. For a renewed certificate,
associate the matching subject key, never the issuer's key.

## Windows store signers

With the Windows provider, `has_private_key()` checks Crypt32 properties
without accessing the key. `get_private_key()` uses an existing NCrypt
handle or opens the associated provider key with
[`CryptAcquireCertificatePrivateKey`](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptacquirecertificateprivatekey).
Acquisition requests CNG only, suppresses UI and disables property repair.
The certificate's association determines the user or machine key location.
Acquisition does not create containers, search other stores or fall back to CryptoAPI.

[CMS](cms.md) checks `NCRYPT_ALLOW_DECRYPT_FLAG` rather than signing permission
when acquiring a native RSA key. A decryption-only key can read a message
without becoming available through the signing API. Reattaching a retained
signer to another certificate does not grant decryption rights.

The signer retains a certificate reference for borrowed handles and releases
caller-owned handles with `NCryptFreeObject`. SSC checks signing permission
and compares the native public blob against the certificate SPKI even for
cached handles. Windows can label an imported P-256 key as ECDH even when
it allows signing. As in .NET, SSC accepts that representation for ECDSA
only when both the key permissions and certificate usage permit signing.
The P-256 curve and both public coordinates must still match.
Only the existing RSA-PSS, RSA PKCS#1 and ECDSA P-256
[signing profiles](crypto.md#signature-profiles) are supported. `NCryptSignHash`
runs silently; a provider requiring interaction may still reject the operation.
No private bytes are requested. Both plain and encrypted private export are
disabled regardless of the provider's export policy. Releasing the signer
never deletes a key. This does not establish trust or Schannel suitability.

## Named Windows keys

Like .NET's [CngKey.Create](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.cngkey.create)
and [CngKey.Open](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.cngkey.open),
creation and reopening are separate operations. They use the Microsoft
Software Key Storage Provider. Select `key_storage_location::current_user`
or `key_storage_location::local_machine` explicitly; access depends on the
calling account. OpenSF also distinguishes user and machine containers,
but its legacy CryptoAPI containers are not NCrypt keys.

```cpp
import std;
import ssc.crypto;

ssc::result<ssc::crypto::private_key> open_signer(std::string_view name)
{
    auto ctx = ssc::provider_context::create(ssc::provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    using namespace ssc::crypto;
    return private_key::open_persisted(*ctx, key_storage_location::current_user, name);
}
```

During provisioning, use `private_key::create_persisted_rsa(ctx, location, name, 3072)`
or `private_key::create_persisted_ec(ctx, location, name, ec_curve::nist_p256)`
with a CNG context. **Success creates durable key material.** Use a nonempty
UTF-8 name of at most 1,024 bytes with no embedded NUL. Creation, opening
and identity import also check the Software KSP's `NCRYPT_MAX_NAME_LENGTH_PROPERTY`
after UTF-16 conversion. A reported limit of 260 permits 259 UTF-16 code
units plus the terminator. Exceeding either limit returns `limit_exceeded`.
An existing name returns `key_already_present`; creation never overwrites or opens it.
Opening a missing name returns `key_not_found`, never a new key. There is
no provider or scope fallback. OpenSSL returns `ssc::errc::not_supported`.

New RSA keys (2048, 3072 or 4096 bits) allow signing and decryption. New
P-256 keys allow signing only. Reopening requires signing permission. Like
[.NET CngKey](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/CngKey.StandardProperties.cs),
SSC reads the algorithm group and queries `PublicKeyLength` before falling
back to `Length` if the native query fails.

Windows can report the same curve as `ECDSA_P256` or generic `ECDSA` with
a named curve. SSC verifies the P-256 tag and coordinate size in the
public key blob, not just the bit count. This accepts `nistP256` and
`secp256r1`, including signing-enabled ECDH keys, but rejects agreement-only
keys with `incompatible_key` and other curves such as `secp256k1` and P-384
with `unsupported_curve`. The handle retains the validated public blob for
subsequent certificate comparisons.

Named keys are never
exportable through SSC, even if another application created the key with
broader permissions. Public SPKI export, certificate requests and
`copy_with_private_key` work without reading private bytes.

Releasing the final wrapper closes the handle, **not** the container.
Creating a key does not install a certificate. Use
[`import_identity`](stores.md#install-an-existing-windows-identity) separately.

## Delete a named Windows key

Like [.NET CngKey.Delete](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.cngkey.delete),
`private_key::delete_persisted()` is an explicit operation on a key instance.
Success deletes the stored key and invalidates the wrapper. Further use,
including another deletion, returns `ssc::errc::invalid_state`. Failure
does not consume the wrapper. Deletion never removes certificates.

Only a wrapper returned by `create_persisted_rsa`, `create_persisted_ec`
or `open_persisted` has storage management rights. Moving the wrapper
transfers those rights. Ephemeral keys and signers from `get_private_key()`
return `ssc::errc::not_supported`, even when the latter can sign a renewal.
If a request, certificate or another wrapper still shares the same SSC key
implementation, deletion returns `key_errc::key_in_use`.

**Use a fresh container name for each rotation.** Like .NET, SSC does not
lock other writers. Windows can delete a replacement if another writer
reuses the name between the public-key check and `NCryptDeleteKey`, even
when the call uses the previously checked handle. If names must be reused,
serialize provisioning and retirement across all writers.

**Deletion is not revocation.** Independent opens, installed certificates
and other processes are not counted. Already-open handles can continue
signing after deletion, and certificate properties may still refer to
the missing container. Remove
associations that should no longer be used and check for renewals sharing
the key. When reopening for cleanup, compare the public key to the expected
identity before deleting. For example, given an explicitly opened `key`
and the `expected_spki` recorded at provisioning:

```cpp
ssc::result<void> retire(ssc::crypto::private_key& key, ssc::byte_view expected_spki)
{
    auto pub = key.public_key();
    if (!pub) return std::unexpected(pub.error());
    if (!std::ranges::equal(pub->export_subject_public_key_info(), expected_spki))
        return std::unexpected(ssc::error{ssc::crypto::key_errc::key_mismatch, "retire"});
    return key.delete_persisted();
}
```

SSC silently reopens the container in its original scope and checks the
algorithm family before comparing public parameters. A missing key reports
`key_not_found`. If the name already refers to a different public key,
including an RSA-to-EC or EC-to-RSA change, SSC returns `key_mismatch`
without deleting the replacement. The check cannot distinguish two
installations of the same key material. The [opt-in .NET check](../../tests/dotnet/README.md#disposable-windows-keys)
exercises both successful deletion and sequential reuse of a name.

## Independent policy choices

Instead of combining [.NET X509KeyStorageFlags](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509keystorageflags?view=net-11.0)
into a bitmask, represent the following decisions separately:

| Choice | Contract |
| --- | --- |
| Ephemeral | Default for generation and loading. No durable container; release native resources after the final reference. |
| Persisted | Explicit Windows named key creation. Installation references an existing key or copies an exportable key into a fresh named container. Never inferred from a PFX attribute. |
| `key_export_policy::non_exportable` | Default. SSC refuses private export. This is not a claim of hardware isolation. |
| `key_export_policy::exportable` | Explicit opt-in during generation or import. Export still requires provider permission. Ordinary exports require encryption. |
| Storage location | Windows user or machine key storage, or an explicit supported destination. Do not reinterpret a location across backends. |

`has_private_key()` is not an access test. Report permission or unsupported
operation errors when acquiring or using a key. Releasing a reference or
removing a certificate does not destroy a persisted key. Never prompt for
credentials during unattended operations. Reject unsupported guarantees.

Prefer `export_encrypted_pkcs8()` or `export_encrypted_pkcs8_pem()` with
explicit password bytes and an iteration count. Supplying a password does
not grant export permission. For legacy OpenSF writers, `export_unencrypted_pkcs8()` requests plain
PKCS#8 DER and `export_unencrypted_pkcs8_pem()` requests PEM. Both return
a `secure_buffer`. Pass `key_export_policy::exportable`
as the final argument to generation or import to allow it. Otherwise export
returns `key_errc::key_not_exportable`. The policy travels with the native
handle through certificate association and store snapshots. It does not
override provider permissions. Never select it because a password is absent,
encryption failed or a TLS backend rejected a key. Importing a plain key
does not grant export permission. Test denial on a non-exportable key and
round-trip an explicitly exportable disposable key with the legacy reader.

## External signers

Model `signature_generator` on [.NET X509SignatureGenerator](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509signaturegenerator?view=net-11.0).
It exposes the public key, supported signature schemes and a signing operation
over the exact to-be-signed bytes. The scheme specifies hashing and encoding;
do not double-hash a provider result. Check the signer against the expected
public key and verify its output before publishing the signed object.

Prefer native OpenSSL provider or Windows CNG key storage handles for TPM/HSM
keys. A later callback adapter can support external signing for requests,
certificates and CRLs. Signing support alone does not imply decryption,
export or TLS capability. Never bridge providers by extracting a private key.

**Acceptance:** Sign after the original wrapper is destroyed, reject export
of a non-exportable key, and verify an ephemeral load leaves no persistent
key. Exercise wrong-key, mixed-provider and failing external signer cases.
