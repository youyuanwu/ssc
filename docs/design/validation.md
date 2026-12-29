# Chain validation and certificate identity

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`chain::build(leaf, policy)` evaluates a certificate for a stated purpose.
It returns `ssc::result<chain_result>`. A successful call means evaluation
completed, **not** that the certificate is trusted.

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
    for (const auto& crl : crls) {
        if (auto added = policy->crls.add(crl); !added)
            return std::unexpected(added.error());
    }

    auto evaluated = x509::chain::build(leaf, *policy);
    if (!evaluated) return std::unexpected(evaluated.error());
    return evaluated->trusted;
}
```

## Policy

| Input | Meaning |
| --- | --- |
| Trust anchors | The leaf's [provider](providers.md) supplies the default: OpenSSL trust paths or Windows system roots for CNG. Explicit custom roots replace that source. |
| Extra certificates | Untrusted intermediates for path construction. A supplied self-signed certificate is not automatically trusted. |
| Verification time | Current UTC time unless supplied, allowing repeatable tests. |
| Purpose | Check key usage, EKU and path constraints. Keep required application EKU OIDs separate from issuance policy OIDs. A server policy requires an expected host and server-auth purpose; client authentication uses a separate purpose. |
| Host identity | Use SSC's [DNS/IP matcher](identity.md) with the caller's expected identifier, not a CN substring, store filter or name read from the peer certificate. |
| [Revocation](revocation.md) | Choose `disabled`, `offline` or `online` explicitly. Select `end_certificate_only`, `exclude_root` (default) or `entire_chain` independently. |

OpenSSL on Windows does not implicitly use the Windows chain engine. Load
custom roots and intermediates with the same backend as the leaf. Never
retry a failed validation using the other provider's trust source.

Offline checks default to `revocation_evidence::supplied_only`. [Supply CRLs
directly](revocation.md) for every checked issuer. Online revocation and issuer
downloads require separate opt-ins and bounded timeouts. Report missing or
stale evidence as unknown, not good. Under a required check, `revoked` and
`revocation_unknown` both prevent trust. If a backend cannot enforce a policy
or network restriction, return `not_supported` rather than approximating it.

## Results and pins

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
