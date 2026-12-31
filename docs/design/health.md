# Certificate health in application code

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

SSC exposes certificate facts and validation results. The application decides
which checks matter, when to run them, what warrants a warning and how to
report it. There is no separate SSC health API.

| Application question | .NET reference | Existing SSC API |
| --- | --- | --- |
| When is the certificate valid? | `X509Certificate2.NotBefore`, `NotAfter` | `cert.not_before()`, `cert.not_after()` |
| Is a private key associated? | `X509Certificate2.HasPrivateKey` | `cert.has_private_key()` |
| Can the process acquire the key? | `GetRSAPrivateKey()`, `GetECDsaPrivateKey()` | `cert.get_private_key()` |
| Does the path satisfy the chosen policy? | `X509Chain.Build()`, `ChainStatus`, `ChainElements` | `chain::build(cert, policy)`, `chain_result::status`, `chain_result::elements` |

## Expiration warnings

An expiration check needs only [certificate metadata](x509.md). In this
example, the application supplies `cert`, a nonnegative `warning_period` and
the reporting functions. The enclosing function returns `ssc::result<void>`
so a metadata error is not mistaken for a healthy certificate.

```cpp
const auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
auto start = cert.not_before();
if (!start) return std::unexpected(start.error());
auto end = cert.not_after();
if (!end) return std::unexpected(end.error());

const auto remaining = *end - now;
if (now < *start) {
    report_not_yet_valid(*start);
} else if (now >= *end) {
    report_expired(*end);
} else if (remaining <= warning_period) {
    report_expiring_soon(remaining);
} else {
    report_ok(remaining);
}
return {};
```

This example follows [TLS selection](tls.md#selecting-credentials): the
identity is no longer usable at `not_after`. The `valid_at` store filter
instead includes that instant. Neither key access nor chain building is
needed to calculate remaining lifetime.

## Key access and chain diagnostics

For a local identity, a key association does not prove access. If the
application needs to check access, inspect the result of `get_private_key()`
without exporting the key. Acquisition does not guarantee a later operation
will succeed. For TLS readiness, use [native credential preparation](native-interop.md)
rather than inferring usability from metadata.

When trust matters, set `policy.verification_time` to the same `now` and
call [chain::build](validation.md). Distinguish an evaluation error from a
completed result with `trusted == false`. Use the existing aggregate status,
leaf-first elements and [revocation evidence](revocation.md) for diagnostics.
Do not report a skipped check as a pass.

Operational warnings are not [TLS peer validation](validation.md#planned-peer-validation)
verdicts. A trusted peer can be nearing expiration, and a certificate with
ample remaining lifetime can have the wrong hostname.

## OpenSF and rotation

OpenSF's `TransportSecurity::ReportCertHealthIfNeeded_LockHeld` compares the
active credential's expiry to `CertificateExpirySafetyMargin` and throttles
repeated reports using `CertificateHealthReportingInterval`. These settings
and Fabric health codes belong to OpenSF, not SSC.

With [caller-driven monitoring](tls.md#caller-driven-monitoring), inspect
`update->active->identity` after a successful `refresh_with_snapshot()`,
including an unchanged scan: time can cross a warning threshold without a
certificate change. Use `selection_errors()` for failed candidate attempts.
If refresh fails, report that error separately and check `current()` for a
still-usable identity. If none is available, report that condition rather
than using an old snapshot for new connections.
