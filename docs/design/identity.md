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

`certificate::matches_hostname(hostname, allow_wildcards = true, allow_common_name = true)`
returns `ssc::result<bool>`. Like [.NET MatchesHostname](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509certificate2.matcheshostname?view=net-11.0),
it distinguishes an ordinary mismatch (`false`) from an invalid argument,
malformed extension or duplicate SAN extension (an error).

- An IP address matches only IP SAN bytes, never a DNS SAN. IPv4 and
  IPv4-mapped IPv6 are distinct. Like .NET, classify short, octal and hex
  IPv4 forms as addresses before trying DNS. IPv6 may be bracketed. A
  nonzero numeric scope cannot match an unscoped IP SAN.
- Compare DNS SANs ignoring ASCII case and one final dot on either side.
  As in .NET, labels start with a letter or digit and can contain hyphens
  and underscores. An empty or NUL-containing DNS entry cannot match but
  blocks DNS CN fallback. Other entries can still match. An empty SAN
  sequence has no entries of either type. Empty email and URI entries
  do not affect matching. Ordinary typed extension lookup remains strict.
- A permitted wildcard occupies the entire leftmost label and matches just
  one label. `*.example.org` matches `api.example.org`, not `example.org`
  or `a.b.example.org`. Allow callers to disable wildcards.
- If there are no SANs of the requested type, allow one subject CN in a
  single-valued RDN. Compare the original hostname literally ignoring ASCII
  case, without wildcard expansion, final-dot removal or IP normalization.
  Multiple CNs or a CN in a multi-valued RDN never match. Pass `false` as
  the last argument to require SANs for both DNS and IP.
- CN fallback follows [.NET's single-element string types](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X500RelativeDistinguishedName.cs):
  UTF8String, BMPString, T61String, IA5String, NumericString and PrintableString.
  Unsupported types do not match; invalid NumericString or PrintableString
  characters are encoding errors. Trim trailing NULs only after interpreting
  the CN value. An interior NUL never terminates the comparison.
- `by_dns_san` is a [literal search](stores.md), not this verifier. Keep
  URI SANs separate: an exact SPIFFE URI match does not validate the trust
  domain, confer a role or substitute for a TLS hostname.

SSC accepts a bounded host identifier, not a URL or endpoint. Supply IDNA
A-labels rather than Unicode, up to 253 ASCII bytes plus an optional final
dot and 63 bytes per label. Embedded NULs, ports and named IPv6 zones are
invalid. These limits are narrower than .NET's URI and address parsers.

The [shared matcher](../../src/x509/hostname.cpp) checks the allowed CN
types and character sets, SAN precedence and wildcard rules. Providers
extract a single eligible CN only when fallback is needed:

- [OpenSSL](../../src/openssl/openssl_names.cppm) locates CN entries by NID,
  checks their RDN set indices and converts the selected value with
  `ASN1_STRING_to_UTF8`.
- [Windows](../../src/windows/crypt32_names.cppm) uses `X509_SEQUENCE_OF_ANY`
  to preserve the encoded RDNs, then validates UTF-8 with explicit lengths.
  The [SAN decoder](../../src/windows/crypt32_extensions.cppm) keeps IA5
  strings length-delimited and passes non-text names separately to Crypt32.
  Otherwise a NUL in one DNS entry can invalidate an unrelated IP or DNS match.

The matcher does not rely on native hostname defaults:
[OpenSSL](https://docs.openssl.org/3.4/man3/X509_check_host/)
allows partial wildcards by default, while [Crypt32's SSL policy](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/ns-wincrypt-httpspolicycallbackdata)
does not expose independent CN-fallback and wildcard switches. Request path
and purpose checks separately via `chain::build`. A match never overrides
a failed native path or TLS check.

## Pins and OpenSF

SSC supplies fingerprints, public keys, the evaluated chain and
[all matching server target indices](validation.md#application-verification-options).
**OpenSF owns the rules.** There is no SSC pinning
policy type, identity stage or application rule index. The adapter maps
`matched_target_indices` back to its immutable configuration, not to the
order of names in the certificate.

For a name-bound rule, require a native match for that name **and** the
corresponding issuer or leaf restriction. With `(A, issuer X)` and
`(B, issuer Y)`, a certificate valid only for A and issued by Y fails.
If both A and B match, consider both rules. Client subject CN restrictions
are a separate OpenSF comparison, not TLS server name matching.

The [shared policy fixture](../../tests/TlsPolicy.cppm) exercises this as
a consumer callback on OpenSSL and Schannel. It checks both rollover orders and rejects
the case where the matching name pins the root but only an unrelated name
pins the immediate issuer. The chain remains trusted even when the callback
denies the peer.

Match a pin set if any of its certificate fingerprints or SPKI digests
matches the specified element of the evaluated path. Allow overlapping pins
during renewal. Never infer issuance from the order of a peer-supplied
bundle. If there is no distinct issuer, an issuer pin does not match.
By default require successful certificate validation as well. Any explicit
exception belongs to [OpenSF's certificate decision](opensf.md#trust-and-authorization);
matching a pin does not change the chain's trust status.

**Acceptance:** Cover SAN/CN disagreement, IPv6, wildcard depth, ambiguous
CNs, invalid hex, a certificate matching two names with different issuer
pins, and renewals with reused and rotated keys.
