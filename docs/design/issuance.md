# Certificate requests, issuance and renewal

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

Follow [.NET CertificateRequest](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.certificaterequest?view=net-11.0).
SSC provides signing operations, not a CA service. The application owns
enrollment, name authorization, serial allocation, audit and publication.

## Request lifecycle

| Proposed operation | Result |
| --- | --- |
| `certificate_request::create(subject, public_key, scheme)` | A local request with explicit subject key and signing scheme |
| `request.create_signing_request(key)` | A signed PKCS#10 CSR after checking that the key matches |
| `certificate_request::load_signing_request(bytes)` | A decoded DER or PEM CSR whose proof-of-possession signature was verified |
| `request.create_self_signed(key, not_before, not_after)` | A certificate associated with the matching key, not automatically trusted |
| `request.create(issuer, not_before, not_after, serial)` | A certificate signed with the issuer's key, containing only the subject's public key |

Use [provider contexts](providers.md) for decoding and [key capabilities](keys.md)
for signing. Keep the subject key algorithm independent of the issuer's
signature scheme. For example, an RSA issuer can sign an EC subject's
certificate. Never attach the issuer's private key to the result.

## Approving an incoming CSR

Like [.NET LoadSigningRequest](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.certificaterequest.loadsigningrequest?view=net-11.0),
verify the signed request before returning it. A verified request shows
possession of a key, not permission to claim a name or become a CA.
Expose requested attributes and [extensions](extensions.md) for review.
Build a fresh issuance request from the approved subject, public key and
explicitly authorized extensions. Never automatically copy requester-supplied
CA privileges, SANs, EKUs or constraints into the signed certificate.

## Issuer checks

- **Root:** require explicit CA basic constraints and certificate-signing
  usage for a new CA. Self-signing a leaf must not grant CA capabilities.
- **Intermediate:** check issuer CA status, `keyCertSign` when key usage is
  present, applicable path length and name constraints. Require explicit
  delegation. Validate the resulting path under the intended trust policy.
- **Leaf:** use a non-CA profile with approved names and purpose. Check
  validity ordering and require the issued interval to fit the issuer's.
  Bind the authority key identifier to the issuer where applicable.
- Require positive, nonzero serials with at most 20 DER INTEGER content
  octets. The issuer must ensure uniqueness. Self-signed issuance uses the
  provider RNG. Renewal creates a new certificate and serial; the subject
  key may be replaced. Publish via [rotation](tls.md), not in-place mutation.

**Acceptance:** Create a disposable root, intermediate and leaf. Verify the
CSR and issued chain independently with .NET. Reject changed CSR bytes,
unapproved names, issuer key mismatch, invalid serials and exhausted path
length. Test renewal with a new key and with the original key.
