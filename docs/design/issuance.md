# Certificate requests, issuance and renewal

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

Follow [.NET CertificateRequest](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.certificaterequest?view=net-11.0).
SSC provides signing operations, not a CA service. The application owns
enrollment, name authorization, serial allocation, audit and publication.

## Self-signed certificates

`certificate_request::create(subject, signer, scheme)` binds a subject to a
retained private-key capability, like .NET's key-bearing `CertificateRequest`
constructors. It does not export the key. Use `rsa_pkcs1_sha256` for
`RSASignaturePadding.Pkcs1`, `rsa_pss_sha256` for `Pss`, or
`ecdsa_p256_sha256` for P-256. The signer selects the provider. A mismatched
scheme is rejected at creation, not silently changed.

Supply a nonempty `distinguished_name` for an existing encoded subject
(up to 64 KiB), or up to 4 KiB of UTF-8 display text. The text subset
accepts CN, O, OU, C, L, S and ST, one attribute per comma-separated RDN,
in display order. Quote values containing separators and double embedded
quotes, e.g. `CN=service.test, O="Team, SSC", C=US`. Use structured
names for multi-valued RDNs, additional OIDs or exact name encodings.

Call `request.add_extension(value, critical)` for each requested extension.
Each type may occur once. No extensions or CA privileges are implicit.

| Type | Input |
| --- | --- |
| `subject_alternative_name` | Up to 256 DNS names (ASCII labels, optional leftmost `*.`) and network-order IPv4/IPv6 byte arrays. URI, email and other names are read-only for now. |
| `key_usage` | Nonempty flags; encipher-only and decipher-only require key agreement. The EC association checks apply before signing. |
| `enhanced_key_usage` | 1-128 distinct numeric OIDs, e.g. server auth `1.3.6.1.5.5.7.3.1` and client auth `1.3.6.1.5.5.7.3.2`. |
| `basic_constraints` | Non-CA or an explicit CA with optional path length. Only a CA can set a path length. |
| `subject_key_identifier` | Explicit identifier bytes (1-64). |
| `authority_information_access` | OCSP and CA Issuers [URI lists](extensions.md#discovery-extensions), 1-256 IA5 strings in total. |
| `crl_distribution_points` | 1-256 IA5 strings. Each URI gets its own distribution point. |

For a self-signed CA, add `basic_constraints{true, 0}` and
`key_usage{key_usage_flags::key_cert_sign | key_usage_flags::crl_sign}`
as critical extensions. SSC requires CA status and certificate-signing
usage together. A path length of zero is distinct from no limit.

`request.create_self_signed(not_before, not_after)` accepts UTC
`std::chrono::sys_seconds` from 1950 through 9999. Like .NET, it rejects
reversed dates and allows equal endpoints. Each call generates a nonzero
unsigned 64-bit serial using the OS RNG. It sets subject and issuer to the
same name, signs the v3 certificate, loads it through the standard decoder
and attaches the same signer with its original export policy. Neither the
request nor the caller's key wrapper must outlive the returned certificate.
Public export does not include the private key. No persistence or trust
change occurs.

OpenSSL builds the X.509 structure and signs with `X509_sign_ctx`. It uses
`ASN1_TIME_adj` with offsets from the Unix epoch so the Windows CRT's date
range does not constrain certificate validity. The Windows native provider
uses Crypt32 to encode the certificate fields and signature envelope, and
BCrypt or NCrypt to sign the exact to-be-signed DER. This supports both
ephemeral and [store-backed signers](keys.md#windows-store-signers) without
creating a key container. See the [usage example](../../README.md#create-a-self-signed-certificate).

## Planned CSR and issuer operations

| Proposed operation | Result |
| --- | --- |
| `certificate_request::create(subject, public_key, scheme)` | A local request with explicit subject key and signing scheme |
| `request.create_signing_request(key)` | A signed PKCS#10 CSR after checking that the key matches |
| `certificate_request::load_signing_request(bytes)` | A decoded DER or PEM CSR whose proof-of-possession signature was verified |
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
