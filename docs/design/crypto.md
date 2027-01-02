# Cryptographic operations and keys

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.crypto;` or `#include <ssc/crypto.hpp>`

This component provides the operations that certificates and CMS need, without
requiring either format. Delegate algorithms and key generation to OpenSSL EVP
on Linux and Windows or CNG on Windows only. Use a [provider context](providers.md)
as the first argument to select a backend for hashing, HMAC, key generation
or import. Keys and hash states retain that choice. Do not port application-specific
cryptographic constructions as general-purpose primitives.

## API

| Operation | API sketch | Result on success |
| --- | --- | --- |
| Digest | `crypto::hash(algorithm, data)` | Algorithm-tagged digest |
| Incremental digest | `hasher::create(algorithm)`, `update(chunk)`, `finish()` or `finish_and_reset()` | Same digest as one-shot hashing |
| Message authentication | `crypto::hmac_sha256(key, data)`, `crypto::hmac_sha512(key, data)` | 32 or 64 MAC bytes; compare via `ssc::fixed_time_equals` |
| Key generation | `private_key::generate_rsa(bits)`, `private_key::generate_ec(curve)` | Opaque, ephemeral key |
| Public key extraction | `key.public_key()` | Public key without private material |
| Signing | `key.sign(scheme, data)` | Signature bytes, not a CMS container |
| Verification | `public_key.verify(scheme, data, signature)` | Boolean validity, distinct from provider failure |

Names in the table are relative to `ssc` or `ssc::crypto`. Fallible operations
use [core results](core.md). Unknown hash algorithms return
`ssc::crypto::errc::invalid_hash_algorithm`. `finish()` consumes the hash state;
further updates return `ssc::errc::invalid_state`.
`finish_and_reset()` returns the current digest and starts an empty
message using the same provider and algorithm. `crypto::to_hex()` emits
uppercase hex without separators. Hash and sign byte sequences exactly,
including embedded nulls.

The Windows backend uses CNG algorithm pseudo-handles and `BCryptHash`
for one-shot SHA-2 and HMAC. Messages larger than `ULONG_MAX` use chunked
`BCryptHashData`. Streaming hashes are reusable: `BCryptFinishHash` resets
the native object. OpenSSL uses `EVP_Q_digest` and `EVP_Q_mac` for one-shot
operations and reinitializes the existing `EVP_MD_CTX` after finalization
when reset is requested. Failed updates or finalization invalidate a stream.

## Signature profiles

| `signature_scheme` | Generation | Signature format |
| --- | --- | --- |
| `rsa_pss_sha256` | `generate_rsa(2048)`, `3072` or `4096` bits | RSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt |
| `rsa_pkcs1_sha256` | Same RSA keys | RSA PKCS#1 v1.5 signature with SHA-256 (`RSASignaturePadding.Pkcs1` in .NET) |
| `ecdsa_p256_sha256` | `generate_ec(ec_curve::nist_p256)` | ECDSA P-256 with SHA-256 and a DER sequence of two integers (`DSASignatureFormat.Rfc3279DerSequence` in .NET) |

`private_key::sign` and `public_key::verify` take the original message and
hash it once. The backend uses `EVP_PKEY_sign` / `EVP_PKEY_verify` or
`BCryptSignHash` / `BCryptVerifySignature`. Crypt32 encodes BCrypt's two
fixed-width components for export. SSC checks the bounded P-256 DER framing
before verification and converts the components to fixed width for BCrypt.

Verification accepts generated public keys and certificate public keys.
RSA verification requires `rsaEncryption` and at least 2048 bits. EC verification
requires P-256, not merely any 256-bit curve. An invalid signature, including
malformed framing, returns `false`. An incompatible key, unknown scheme or
provider failure returns an error. Never retry under a different scheme.
BCrypt can return `STATUS_INVALID_PARAMETER` for a signature outside the RSA
modulus. Only map that status to `false` after confirming the range against
the public key; preserve other argument errors as provider failures.
Signature verification is not certificate trust or key usage validation.

## Certificate public keys

`certificate::public_key()` returns `result<crypto::public_key>`. Copies share
an immutable native owner. `algorithm()` returns the SPKI algorithm OID, like
`.NET PublicKey.Oid`. An EC key does not by itself imply ECDSA or ECDH usage.
`key_size()` queries the provider on demand for RSA (`rsaEncryption`) and
EC (`id-ecPublicKey`) keys and returns `errc::not_supported` from SSC core for
other OIDs. Inspection does not validate the key for a cryptographic operation.

The same field accessors work for generated and certificate-backed keys:

- `encoded_key_value()` returns `result<bytes>` corresponding to .NET
  `PublicKey.EncodedKeyValue.RawData`: the `subjectPublicKey` BIT STRING
  payload, without the tag, length or unused-bit count. For RSA this is a
  DER `RSAPublicKey`; for P-256 it is the encoded EC point.
- `encoded_parameters()` returns `result<std::optional<bytes>>` corresponding
  to `PublicKey.EncodedParameters?.RawData`. It preserves the complete DER
  parameter value, including its tag and length. Absent parameters are
  `std::nullopt`, distinct from an explicit DER NULL (`05 00`).

Both accessors return owned copies from the original SPKI, without a native
key export. Invalid field framing or BIT STRING padding returns
`key_errc::invalid_key_encoding`. Key bytes alone omit the algorithm and
parameters; use the complete SPKI for new public-key pins.

`export_subject_public_key_info()` copies the original DER slice, preserving
algorithm parameters even when the provider cannot use that key type.
`export_subject_public_key_info_pem()` encodes those bytes with the `PUBLIC KEY`
label. `spki_fingerprint(algorithm)` hashes the same slice without exporting it.
Only the bounded certificate field framing is read by SSC; the provider
supplies the algorithm OID, bit length, PEM encoding and digest.

## Key lifetime and exchange

`private_key` is a move-only capability, not a byte array. Ordinary generation uses
ephemeral EVP or BCrypt handles. `public_key()` exports only SPKI; the public
object is usable after the private handle is destroyed. Moved-from private
keys report `invalid_state`. Generation and all private-key imports
default to `key_export_policy::non_exportable`. Only an explicit opt-in
permits private export, including encrypted output.
Explicit [named Windows keys](keys.md#named-windows-keys) use NCrypt and
do not permit private export.

See [key ownership and storage](keys.md) for export permissions, persistence
and planned external signing. A key
can be usable for signing without being readable or exportable. Destroying a
wrapper releases the reference, not a persisted key container.

- Standalone public key import from DER SubjectPublicKeyInfo (SPKI) and PEM is planned.
- Prefer [encrypted PKCS#8](encoding.md#encrypted-pkcs8) with an explicit password. Allow [explicit plain
  import](encoding.md) for existing identities. All exports require both
  key policy and provider permission. [Legacy plain export](keys.md) is a
  separate operation, never a fallback. Return secrets in a `secure_buffer`.
- [PKCS#12](x509.md) belongs to the certificate layer because it associates
  certificates, keys and chains. A certificate fingerprint is not a key ID.
- Keep legacy account password derivation and its data encodings in OpenSF.
  Add standard provider-backed KDFs only for a concrete interoperable format.

**Acceptance:** Use published hash and HMAC vectors. Compare streamed and
single-call digests. Verify signatures across providers and .NET using the
same scheme and encoding, including altered data and a different public key.
Test that a non-exportable signing key works without exporting its bytes.
