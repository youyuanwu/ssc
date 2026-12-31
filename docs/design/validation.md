# Chain validation and certificate identity

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`chain::build(leaf, policy)` evaluates a certificate against system or custom roots.
It returns `ssc::result<chain_result>`. A successful call means evaluation
completed, **not** that the certificate is trusted.

## Implemented: offline system and custom root trust

`chain::build(leaf)` uses `chain_trust_mode::system`, matching the
[.NET default](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.trustmode?view=net-11.0).
The leaf's provider selects the trust source:

- CNG uses Crypt32's current-user chain engine, including locally available
  issuers and system roots. SSC disables AIA and automatic root updates.
- OpenSSL uses its default CA bundle and directories. `SSL_CERT_FILE` and
  `SSL_CERT_DIR` override them independently. Separate directories with `:`
  on Linux or `;` on Windows. Empty settings disable the corresponding
  sources. With no anchors, validation returns an untrusted path, not an
  operational error. There is no fallback to Windows or .NET user stores.

**Use only trusted CA directories.** Like [.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCachedSystemStoreProvider.cs#L202),
SSC reads regular files nonrecursively, including ordinary filenames and
hashed links. A file does not need a particular extension or an OpenSSL
hash to supply a root. Unavailable files are skipped. SSC reads ordinary
PEM certificates until the first decoding failure in each file, retaining
the valid prefix. Non-self-issued certificates are untrusted intermediates.
The system snapshot is separate from the policy collections and bounded
to 4,096 files, 128 MiB input, 4,096 certificates and 64 MiB DER per build.

In either mode, add untrusted issuer candidates to `extra_store`. Use the
leaf's provider context to construct `chain_policy` for non-default providers.
The two policy collections together may contain up to 4,096 certificates
and 64 MiB of DER. See the [example](../../README.md#validate-a-chain).

**Migration:** callers that populate `custom_trust_store` must now set
`policy.trust_mode = chain_trust_mode::custom_root_trust`. Like .NET, SSC
returns `invalid_argument` for a nonempty custom trust store in system mode.
Custom mode replaces system trust, even when the custom store is empty.
A non-self-issued intermediate in
`custom_trust_store` is an issuer candidate, not a trust anchor. Like
[.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509ChainProcessor.cs#L159),
SSC compares the encoded subject and issuer names and places non-matching
entries alongside the other untrusted intermediates in OpenSSL. This lets
a path continue through an issuer in `extra_store`.

Set `verification_time` to UTC `std::chrono::sys_seconds` for reproducible
evaluation, or leave it unset for the current time. Years outside 1950-9999
are invalid. A provider unable to represent a time (notably some Windows
OpenSSL 3 builds) returns `not_supported`. At the exact `notAfter` second,
OpenSSL 3 reports expiration while Crypt32 and OpenSSL 4 accept that second.
SSC does not adjust the requested time. Both trust modes default to .NET
`NoCheck` and `DisableCertificateDownloads = true`. Set `revocation_mode`
to `offline` and supply [full CRLs](revocation.md) to check the selected
path at the same time. Hostname verification is separate.
For a named server, also require a positive
[`leaf.matches_hostname(expected_host)`](identity.md#names) result. Pass
`true, false` after the host to allow wildcards but require SANs.

In custom mode, Crypt32 uses an exclusive root store and runs the same
offline base chain policy. Its exclusive engine cannot also
restrict the intermediate store, so SSC stops at any unsupplied issuer and
reports `partial_chain`. OpenSSL uses a fresh `X509_STORE` without default
paths or partial-chain trust. Both require an exact DER match to a supplied
root before reporting trust.

During rotation, use Authority Key Identifiers (AKI) matching the intended
issuer's Subject Key Identifier. With two valid, same-name issuers and no
AKI, [OpenSSL selects the first match without backtracking](https://docs.openssl.org/3.5/man1/openssl-verification-options/#certification-path-building).
If its key is wrong, verification can report `not_signature_valid` even
when a later candidate would work. Crypt32 can select the correct issuer.

`chain_result::elements` owns public certificates (`cert`) in leaf-first
order. The index is the depth. `status` is a `chain_status_flags` mask on
both the result and elements. `not_time_valid` covers early and expired
certificates. An unsupported critical extension can also set `invalid_extension`
on Crypt32. A CA missing `keyCertSign` can yield `invalid_basic_constraints`
on OpenSSL and `not_valid_for_usage` on Crypt32, as in .NET.
`revoked`, `explicit_distrust` and `has_weak_signature` preserve native
findings even with network checks disabled. Absence of `revoked` does not
prove revocation was checked. Unmapped errors set `other`, never success. `native_status`
retains the Crypt32 error mask (or a standalone base policy error) or the
OpenSSL verification code. Crypt32 can report multiple failures and may
report `partial_chain` only on the path. OpenSSL normally reports its first
failure at a specific depth. A clean element alone is not a trust verdict.

## Application policy

`chain_policy::application_policy` corresponds to
[X509ChainPolicy.ApplicationPolicy](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.x509certificates.x509chainpolicy.applicationpolicy?view=net-11.0).
An empty list requests no particular purpose. Supply up to 128 canonical
numeric OIDs of at most 128 bytes each. Use `enhanced_key_usage::server_auth`
or `enhanced_key_usage::client_auth` for the two TLS roles. Listing both
requires **both**, not either. Use distinct OIDs: Crypt32 and .NET on Unix
can disagree on duplicate requests.

- Each certificate, including the root, must permit every requested OID.
  A missing EKU is unrestricted. A present, empty EKU permits no requested
  purpose. `enhanced_key_usage::any` (`2.5.29.37.0`) in a certificate permits
  all purposes. Requesting that OID does not disable checking.
- Microsoft Application Policies (`1.3.6.1.4.1.311.21.10`) takes precedence
  over EKU on the same certificate. Like .NET, SSC reads the policy
  identifier and checks the framing of one optional qualifier field without
  interpreting its contents.
- A mismatch sets `not_valid_for_usage` on the restricting certificate and
  its descendants, preserving other errors.

Even with no requested application purpose, chain validation checks the
encoding of Certificate Policies (`2.5.29.32`), Policy Mappings (`2.5.29.33`),
Policy Constraints (`2.5.29.36`) and Inhibit Any Policy (`2.5.29.54`).
Malformed policy data sets `invalid_policy_constraints` and `invalid_extension`
on the affected certificate and prevents trust. A usage mismatch can be
reported alongside these flags. This is a structural check, not issuance-policy
matching: issuance policy OIDs neither grant nor restrict application purposes.

Crypt32 receives `USAGE_MATCH_TYPE_AND` during path construction. Like
[.NET on Unix](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificatePolicy.cs#L249),
SSC checks application policies on the path selected by OpenSSL. A policy
mismatch alone therefore leaves the native OpenSSL verification code at
zero. Check `trusted`, not `native_status`. This is not a complete TLS
credential, KeyUsage, or peer identity check.

## Planned: peer validation

The following extended policy and stage diagnostics are design proposals.

```cpp
#include <expected>
#include <span>
#include <string_view>
import ssc.x509;

namespace x509 = ssc::x509;

ssc::result<bool> trusted_server(
    const x509::certificate& leaf,
    std::string_view expected_dns_name,
    std::span<const x509::certificate_revocation_list> crls)
{
    auto policy = x509::chain_policy::tls_server(
        expected_dns_name, x509::revocation_mode::offline);
    if (!policy) return std::unexpected(policy.error());
    policy->crls.assign(crls.begin(), crls.end());

    auto evaluated = x509::chain::build(leaf, *policy);
    if (!evaluated) return std::unexpected(evaluated.error());
    return evaluated->trusted;
}
```

### Policy

| Input | Meaning |
| --- | --- |
| Trust anchors | The leaf's [provider](providers.md) supplies the default: OpenSSL trust paths or Windows system roots for CNG. Explicit custom roots replace that source. |
| Extra certificates | Untrusted intermediates for path construction. A supplied self-signed certificate is not automatically trusted. |
| Verification time | Current UTC time unless supplied, allowing repeatable tests. |
| Purpose | Check key usage, EKU and path constraints. Keep required application EKU OIDs separate from issuance policy OIDs. A server policy requires an expected host and server-auth purpose; client authentication uses a separate purpose. |
| Host identity | Use SSC's [DNS/IP matcher](identity.md) with the caller's expected identifier, not a CN substring, store filter or name read from the peer certificate. |
| [Revocation](revocation.md) | Choose `no_check` (default) or `offline`. Select `end_certificate_only`, `exclude_root` (default) or `entire_chain` independently. |

OpenSSL on Windows does not implicitly use the Windows chain engine. Load
custom roots and intermediates with the same backend as the leaf. Never
retry a failed validation using the other provider's trust source.

Offline checks use only caller-supplied evidence. [Supply CRLs
directly](revocation.md) for every checked issuer. Online revocation and issuer
downloads require separate opt-ins and bounded timeouts. Report missing or
stale evidence as unknown, not good. A checked revocation prevents trust.
Unknown also prevents trust except at the trusted anchor, as in .NET.
If a backend cannot enforce a policy
or network restriction, return `not_supported` rather than approximating it.

### Results and pins

Return chain elements leaf-first, retaining each certificate, depth and all
observed statuses. Examples include `expired`, `not_yet_valid`, `partial_chain`,
`untrusted_root`, `invalid_usage` and `revoked`. Report policy-wide failures
such as `name_mismatch` separately. Preserve provider-specific detail without
requiring the caller to interpret native codes to make a decision.

| Outcome | API result |
| --- | --- |
| Invalid policy or provider cannot run | `std::unexpected(error)` |
| Evaluation completed but a check failed | `chain_result{trusted = false, ...}` |
| All required checks passed | `chain_result{trusted = true, ...}` |

### Distinguishing incomplete checks from a clean path

Record `passed`, `failed`, `not_requested` or `incomplete` for each stage:
path validation (including time and constraints), purpose, name, required
pins and revocation. Keep per-depth evidence outcomes and normalized reasons
alongside native errors. `trusted` requires every requested check to pass.

Validate the path and purpose independently of revocation, then evaluate the
same path against [revocation evidence](revocation.md). Do not infer a clean
path from the absence of another error. For example, [OpenSSL verification](https://docs.openssl.org/3.4/man3/X509_verify_cert/)
can stop on the first failure. Preserve that failure, mark unperformed
required checks incomplete and never waive an error to force a complete
list. An unavailable CRL cannot mask an expired intermediate or bad name.

These diagnostics allow the [OpenSF adapter](opensf.md) to identify an
isolated offline failure without adding a general ignore-unknown option to
SSC. Incomplete diagnostics cannot authorize an exception.

An optional [identity policy](identity.md) narrows the set of trusted peers.
Match a leaf or immediate issuer certificate fingerprint or SPKI digest from
the **validated path**. A leaf certificate pin changes on reissue; an SPKI pin can survive
renewal with the same key. Allow overlapping pins during planned rotation.
Reject an explicitly empty pin set. A matching pin never overrides a failed
chain, hostname or revocation check. Application roles and OpenSF peer
exceptions are not SSC trust decisions.

**Acceptance:** Use an isolated root, intermediate and leaf at a fixed time.
Test absent intermediates, an unrelated root, wrong name, wrong EKU, expiry,
unavailable revocation data and an explicitly revoked leaf. Verify a matching
pin cannot rescue a failed chain and that offline evaluation makes no network
requests.
