# Certificate identity and matching

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

Three questions need different APIs: which certificate did the store return,
which peer name does it represent, and is that peer trusted? A successful
match answers only the question asked. It never bypasses [chain validation](validation.md).

## Identifiers

| Value | Identifies | Behavior on renewal |
| --- | --- | --- |
| `certificate::fingerprint(algorithm)` | Digest of the complete DER certificate | Changes on reissue |
| `public_key::spki_fingerprint(algorithm)` | Digest of DER SubjectPublicKeyInfo, including algorithm parameters | Stable if the same SPKI is reused |
| Issuer and serial number | A certificate within one issuer's serial space | A new issuance needs a new serial |
| Subject and authority key identifiers (SKI/AKI) | Hints for locating potential issuers | Not proof of issuance or trusted pins |

Follow [.NET FindByThumbprint](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2collection.findbythumbprint?view=net-11.0):
`certificate_collection::find_by_thumbprint` accepts digest bytes or hex
with an explicit algorithm. It and `find(by_fingerprint{digest})` validate
digest length before scanning. Accept either hex case, emit
uppercase hex without separators and never guess the algorithm by length.

For existing OpenSF identifiers, `certificate::legacy_sha1_thumbprint()`
returns the 20-byte SHA-1 digest of the original certificate DER. Format it
with `crypto::to_hex` for the equivalent of .NET `X509Certificate2.Thumbprint`.
`certificate_collection::find_by_legacy_sha1_thumbprint` accepts 20 bytes
or 40 hex digits without separators. Leave SF text normalization to the
future adapter. SHA-1 is not available for generic hashes, signatures or
SPKI pins. Use SHA-256 for new identifiers.

## Names

`certificate::matches_hostname(host, options)` returns `ssc::result<bool>`.
Like [.NET MatchesHostname](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.matcheshostname?view=net-11.0),
separate invalid inputs or malformed extensions from valid non-matches.

- Match a parsed IP address against IP SAN bytes, never a DNS string or CN.
- Compare ASCII DNS names case-insensitively. Require IDNA A-labels for
  internationalized hosts. Reject embedded nulls and malformed names.
- A permitted wildcard occupies the entire leftmost label and matches just
  one label. `*.example.org` matches `api.example.org`, not `example.org`
  or `a.b.example.org`. Allow callers to disable wildcards.
- Unlike .NET's default, disable CN fallback. A legacy opt-in permits one
  unambiguous literal CN only when there is no DNS SAN, never after a mismatch.
- `by_dns_san` is a [literal search](stores.md), not this verifier. Keep
  URI SANs separate: an exact SPIFFE URI match does not validate the trust
  domain, confer a role or substitute for a TLS hostname.

Use the same SSC matcher for standalone queries and the hostname step in
`chain::build`. Decode typed SANs and subject fields through the provider.
Do not rely on native defaults: [OpenSSL](https://docs.openssl.org/3.4/man3/X509_check_host/)
allows partial wildcards by default, while [Crypt32's SSL policy](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-httpspolicycallbackdata)
does not expose independent CN-fallback and wildcard switches. Request path
and purpose checks separately from name matching. An SSC mismatch produces
`name_mismatch`; never override a failed native path or TLS check.

## Pins and OpenSF

An `identity_policy` can bind an expected name to a set of allowed leaf or
immediate issuer fingerprints or SPKI digests. Evaluate the name and its own
pin set together; never combine one rule's name with another rule's issuer.
Take issuer identities from the validated path, not an untrusted bundle.
If there is no distinct issuer, an issuer pin does not match.

**Acceptance:** Cover SAN/CN disagreement, IPv6, wildcard depth, invalid hex,
two names with different issuer pins, and renewals with reused and rotated keys.
