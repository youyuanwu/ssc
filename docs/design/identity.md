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

The proposed `x509::identity_policy` is a nonempty list of alternative
rules for [TLS peer verification](validation.md#application-verification-options).
Each rule specifies a typed name, leaf pins, immediate issuer pins or a
combination. An absent policy adds no restriction. Reject empty rules and
explicitly empty pin sets.

| Name kind | Comparison |
| --- | --- |
| `dns_name` | A configured DNS reference, not a pattern supplied by the caller. Use the native TLS hostname rules for the server certificate, including SAN precedence. |
| `ip_address` | A configured IP reference. Use native IP verification, not a textual DNS or CN comparison. |
| `subject_cn_exact` | Require one unambiguous subject CN and compare the decoded value exactly, without wildcard or substring matching. This is an application restriction, never a substitute for server DNS/IP verification. |

Evaluate rules in configuration order and report the zero-based index of
the first complete match. For a server DNS/IP rule the reference must be
one of `target_host` or `additional_target_hosts` and match that certificate.
If several names match, evaluate each rule with its own pins, not just the
first name reported by the provider. For example, with `(A, issuer X)` and
`(B, issuer Y)`, a certificate valid only for A and issued by Y fails.
For client certificates use subject or pin rules, not a server target.

Match a pin set if any of its certificate fingerprints or SPKI digests
matches the specified element of the validated path. Allow overlapping pins
during renewal. Never take issuer identities from an untrusted bundle.
If there is no distinct issuer, an issuer pin does not match. These checks
can only narrow trust; they do not replace the TLS server hostname check.

**Acceptance:** Cover SAN/CN disagreement, IPv6, wildcard depth, ambiguous
CNs, invalid hex, a certificate matching two names with different issuer
pins, and renewals with reused and rotated keys.
