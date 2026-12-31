# Distinguished names and typed extensions

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

## X.500 names

**Available now:** `encoded()` and `rdns()` preserve the name DER and RDN
groups. Each attribute has an `oid`, an `encoded_value` including its tag,
and optional UTF-8 `text` converted by the native provider, including for
BMPString and UTF8String. Non-string values remain available as DER.
`format()` reverses the RDN sequence
for display, groups attributes with ` + ` and quotes values containing
separators. Surname (`2.5.4.4`) and given name (`2.5.4.42`) use `SN` and
`G`. Unknown attribute types retain the `OID.` prefix and dotted number.
Unrecognized value encodings use `#` followed by DER hex.
The display format is not a canonical identity or a general RFC 4514 codec.
For issuance, [certificate requests](issuance.md) accept a structured name
or a bounded text subset. A general name builder is planned.

`distinguished_name::from_der` preserves the encoded name and exposes the
ordered sequence of relative distinguished names (RDNs). An RDN can contain
multiple attributes. Keep repeated OIDs, unknown attributes and encoded
string types. Do not flatten a name into a map or parse it by splitting on
commas.

`distinguished_name_builder` accepts common names, organizations, organizational
units, country codes and explicit OID/value pairs. Like
[X500DistinguishedNameBuilder](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x500distinguishednamebuilder?view=net-11.0),
accept additions in display order and reverse the RDN sequence for DER.
`add_rdn` groups attributes in one RDN.
Keep [store](stores.md) encoded-name equality separate from display formatting
and provider path validation.

## Extension collection

**Available now:** raw iteration and typed reads of `basic_constraints`,
`key_usage`, `enhanced_key_usage`, `subject_alternative_name`,
`subject_key_identifier` and `authority_key_identifier`. IP values
are network-order bytes. Other GeneralName forms retain their full tagged
encoding in `other_names`. The remaining typed decoders and validation
policies below are planned.

`certificate::find_extension(oid)` and `certificate::get_extension<T>()`
look up one extension directly in the native certificate, without copying
the other extensions. `certificate::extensions()` returns an owning snapshot
on demand for iteration or repeated lookups.
Each `extension` owns an OID, critical flag and the DER bytes inside the
extension's OCTET STRING. Use numeric dotted OIDs for interchange; friendly
names are optional display data. Retain unrecognized extensions for inspection.

```cpp
auto san = cert.get_extension<ssc::x509::subject_alternative_name>();
```

On a snapshot, `find("2.5.29.17")` returns an owning raw extension if present. `get<T>()`
returns `ssc::result<std::optional<typed_extension<T>>>`; the wrapper exposes
`oid`, `critical`, `raw_data` and the decoded `value`. Absence is an empty
optional. Direct and snapshot lookup require canonical numeric dotted OIDs
and report `certificate_errc::duplicate_extension` for repeated OIDs.
Malformed typed values return `certificate_errc::invalid_extension`;
resource limits still return `ssc::errc::limit_exceeded`. Raw iteration must
not silently discard duplicates. Validation rejects unhandled critical
extensions even if the application never asks to decode them.

| Proposed type | Fields and use |
| --- | --- |
| `basic_constraints` | `certificate_authority` and optional `path_length`; distinguish zero from absent |
| `key_usage` | `flags` uses .NET `X509KeyUsageFlags` bit values. `has(a \| b)` requires both flags. |
| `enhanced_key_usage` | Purpose OIDs, including server/client authentication and code signing |
| `subject_alternative_name` | DNS, IP, URI and email entries; preserve other GeneralName forms |
| `subject_key_identifier`, `authority_key_identifier` | `key_identifier` bytes; AKI also supports `raw_issuer`, a single directory `named_issuer` and padded `serial_number` bytes |
| `authority_information_access` | URI locations by access method OID, including OCSP and CA Issuers |
| `crl_distribution_points` | Ordered URI locations from distribution point full names |
| `certificate_policies` | Policy OIDs and encoded qualifiers |
| `name_constraints` | Permitted and excluded subtrees |

Use the same typed values when building [requests and certificates](issuance.md).
`add_extension` accepts DNS and IP SANs directly. A general SAN builder
with URI and email methods is planned. Explicitly set criticality when adding an extension. Reject duplicate
OIDs and inconsistent CA, path length and signing usages before signing.
Parsing AIA or distribution points must never initiate [retrieval](revocation.md).

## Discovery extensions

```cpp
namespace x509 = ssc::x509;
auto aia = cert.get_extension<x509::authority_information_access>().value();
if (aia) {
    auto ocsp = aia->value.enumerate_ocsp_uris();
    auto issuers = aia->value.enumerate_ca_issuers_uris();
    auto other = aia->value.enumerate_uris("1.2.3.4");
}
auto cdp = cert.get_extension<x509::crl_distribution_points>().value();
if (cdp) {
    const auto& uris = cdp->value.uris;
}
```

Like .NET's `X509AuthorityInformationAccessExtension`, AIA enumeration filters
by exact method OID and URI name type. `uri_entries()` exposes the ordered
method/URI pairs. The CDP projection collects only `fullName` URIs in point
and name order, not relative names or `cRLIssuer` URIs. Use `raw_data` for
grouping, reason masks, issuers and non-URI names. The URI projection alone
does not establish CRL scope and cannot reproduce those fields on reissue.

SSC checks the original GeneralName tags before filtering. Constructed URI
strings, malformed registered IDs and invalid EDI party names are errors.
Like .NET, discovery treats IP addresses as octet strings rather than
applying SAN address-length checks. X.400 and directory names remain opaque.
Method and name OIDs support up to 64 arcs and 128 bits per encoded
subidentifier, including UUID-sized arcs that Crypt32 can render as empty.

These are untrusted IA5 strings, not validated URLs. Empty strings, embedded
NULs, duplicates and arbitrary schemes are preserved. Neither reading nor
issuing an extension performs DNS lookup, downloads data or changes trust.

```cpp
request.add_extension(x509::authority_information_access{
    {"http://example.invalid/ocsp"}, {"http://example.invalid/ca.cer"}}, false).value();
request.add_extension(x509::crl_distribution_points{
    {"http://example.invalid/ca.crl"}}, false).value();
```

Issuance follows the .NET AIA constructor (OCSP first, then CA Issuers) and
`CertificateRevocationListBuilder.BuildCrlDistributionPointExtension` (one
full-name point per URI). Each extension needs 1-256 entries in total.
`add_extension` rejects non-ASCII strings and unsupported AIA methods.
The normal certificate size limit applies.

**Acceptance:** Round-trip a multi-valued RDN, an escaped comma, repeated
attributes, mixed SAN types and unknown extensions. Test absent, malformed
and duplicate extensions separately, plus unknown critical extension rejection.
