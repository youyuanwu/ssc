# Distinguished names and typed extensions

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

## X.500 names

**Available now:** `encoded()` and `rdns()` preserve the name DER and RDN
groups. Each attribute has an `oid`, an `encoded_value` including its tag,
and optional `text` for UTF8String, PrintableString and IA5String. Other
encodings remain available as DER. Builders and formatting are planned.

`distinguished_name::from_der` preserves the encoded name and exposes the
ordered sequence of relative distinguished names (RDNs). An RDN can contain
multiple attributes. Keep repeated OIDs, unknown attributes and encoded
string types. Do not flatten a name into a map or parse it by splitting on
commas.

`distinguished_name_builder` accepts common names, organizations, organizational
units, country codes and explicit OID/value pairs. Like
[X500DistinguishedNameBuilder](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x500distinguishednamebuilder?view=net-11.0),
accept additions in display order and reverse the RDN sequence for DER.
`add_rdn` groups attributes in one RDN. Escape display values per RFC 4514.
Keep [store](stores.md) encoded-name equality separate from display formatting
and provider path validation.

## Extension collection

**Available now:** raw iteration and typed reads of `basic_constraints`,
`key_usage`, `enhanced_key_usage` and `subject_alternative_name`. IP values
are network-order bytes. Other GeneralName forms retain their full tagged
encoding in `other_names`. The remaining typed decoders and validation
policies below are planned.

`certificate::extensions()` returns an owning snapshot on demand.
Each `extension` owns an OID, critical flag and the DER bytes inside the
extension's OCTET STRING. Use numeric dotted OIDs for interchange; friendly
names are optional display data. Retain unrecognized extensions for inspection.

```cpp
auto extensions = cert.extensions();
if (!extensions) return std::unexpected(extensions.error());
auto san = extensions->get<ssc::x509::subject_alternative_name>();
```

`get<T>()` returns `ssc::result<std::optional<T>>`: absence is an empty
optional; a malformed value or duplicate OID is an error. Raw iteration must
not silently discard duplicates. Validation rejects unhandled critical
extensions even if the application never asks to decode them.

| Proposed type | Fields and use |
| --- | --- |
| `basic_constraints` | CA flag and optional path length; distinguish zero from absent |
| `key_usage` | Signature, key agreement, encipherment, certificate and CRL signing bits |
| `enhanced_key_usage` | Purpose OIDs, including server/client authentication and code signing |
| `subject_alternative_name` | DNS, IP, URI and email entries; preserve other GeneralName forms |
| `subject_key_identifier`, `authority_key_identifier` | Key identifiers and optional authority issuer/serial |
| `authority_information_access` | Access method OIDs and locations for issuer discovery or OCSP |
| `crl_distribution_points` | Distribution point names, reasons and issuers |
| `certificate_policies` | Policy OIDs and encoded qualifiers |
| `name_constraints` | Permitted and excluded subtrees |

Use the same typed values when building [requests and certificates](issuance.md).
`subject_alternative_name_builder` accepts separate DNS, IP, URI and email
methods. Explicitly set criticality when adding an extension. Reject duplicate
OIDs and inconsistent CA, path length and signing usages before signing.
Parsing AIA or distribution points must never initiate [retrieval](revocation.md).

**Acceptance:** Round-trip a multi-valued RDN, an escaped comma, repeated
attributes, mixed SAN types and unknown extensions. Test absent, malformed
and duplicate extensions separately, plus unknown critical extension rejection.
