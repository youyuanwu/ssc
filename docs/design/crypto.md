# Cryptographic operations and keys

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.crypto;` or `#include <ssc/crypto.hpp>`

This component provides the operations that certificates and CMS need, without
requiring either format. Delegate algorithms and key generation to OpenSSL EVP
on Linux and Windows or CNG on Windows only. Use a [provider context](providers.md)
as the first argument to select a backend for hashing, HMAC, key generation
or import. Keys and hash states retain that choice. Do not port application-specific
cryptographic constructions as general-purpose primitives.

## Proposed API

| Operation | API sketch | Result on success |
| --- | --- | --- |
| Digest | `crypto::hash(algorithm, data)` | Algorithm-tagged digest |
| Incremental digest | `hasher::create(algorithm)`, `update(chunk)`, `finish()` or `finish_and_reset()` | Same digest as one-shot hashing |
| Message authentication | `crypto::hmac_sha256(key, data)` | MAC bytes; compare via `ssc::fixed_time_equals` |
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

Start with SHA-256/384/512 and HMAC-SHA-256. Keep SHA-1 available only for
legacy certificate identifiers, not as a signing default. Specify complete
signature profiles rather than accepting arbitrary strings: for example
RSA-PSS with SHA-256, MGF1-SHA-256 and a digest-length salt, or ECDSA P-256
with SHA-256 and DER-encoded signatures. Convert native encodings internally.
Do not silently switch schemes when a key cannot perform an operation.

## Certificate public keys

`certificate::public_key()` returns `result<crypto::public_key>`. Copies share
an immutable native owner. `algorithm()` returns the SPKI algorithm OID, like
`.NET PublicKey.Oid`. An EC key does not by itself imply ECDSA or ECDH usage.
`key_size()` queries the provider on demand for RSA (`rsaEncryption`) and
EC (`id-ecPublicKey`) keys and returns `errc::not_supported` from SSC core for
other OIDs. Inspection does not validate the key for a cryptographic operation.

`export_subject_public_key_info()` copies the original DER slice, preserving
algorithm parameters even when the provider cannot use that key type.
`export_subject_public_key_info_pem()` encodes those bytes with the `PUBLIC KEY`
label. `spki_fingerprint(algorithm)` hashes the same slice without exporting it.
Only the bounded certificate field framing is read by SSC; the provider
supplies the algorithm OID, bit length, PEM encoding and digest.

## Key lifetime and exchange

See [key ownership and storage](keys.md) for persistence, export permissions
and external signing. `private_key` is a move-only capability, not a byte
array. Retain the provider reference while an operation is in flight. A key
can be usable for signing without being readable or exportable. Destroying a
wrapper releases the reference, not a persisted key container.

- Standalone public key import from DER SubjectPublicKeyInfo (SPKI) and PEM is planned.
- Prefer encrypted PKCS#8 with an explicit password. Allow [explicit plain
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
