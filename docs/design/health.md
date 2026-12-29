# Certificate health and diagnostics

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.x509;` or `#include <ssc/x509.hpp>`

`certificate_health::evaluate(cert, policy)` returns `ssc::result<health_report>`.
It answers whether a certificate is ready for a stated use, independently of
TLS and without mutating a store. A report is not a peer authorization decision.

## Inputs and result

`health_policy` specifies an evaluation time, a nonnegative expiry warning
window, an optional required key operation and an optional [chain policy](validation.md).
Use the same instant for every check. With only a warning window, read
metadata only: no private key access, network activity or signing operation.

`health_report` contains the certificate fingerprint, expiry, signed remaining
lifetime and a list of findings with stable codes, severity and optional chain
depth. Preserve every finding rather than returning the first failure. Record
which checks ran; skipped checks are not passes.

| Condition | Finding | Severity |
| --- | --- | --- |
| Before `not_before` or after `not_after` | `not_yet_valid` or `expired` | Error |
| Valid but remaining lifetime is at or below the window | `expiring_soon` | Warning |
| Required key absent or access denied | `key_missing` or `key_inaccessible` | Error |
| Wrong usage or unsupported key operation | `invalid_usage` or `key_unusable` | Error |
| Requested validation cannot establish trust | Chain findings, including partial chain, revocation or unknown status | Error |

The highest severity determines overall health. A completed negative check
is a report, not an API failure. Invalid options or inability to perform a
requested evaluation return an error. Key access checks cannot guarantee a
later operation will succeed. Never include secret data in diagnostics.

## OpenSF and rotation

OpenSF's `TransportSecurity::ReportCertHealthIfNeeded_LockHeld` compares the
active credential's expiry to `CertificateExpirySafetyMargin` and throttles
repeated reports. SSC supplies the assessment; the application supplies the
margin, scheduling, health codes and notification throttling. Evaluate the
active and replacement credentials separately. A failed replacement must not
hide a warning about the active credential or trigger its removal.

**Acceptance:** With a fixed clock, check both sides of the warning threshold
and exact equality, expiry, multiple simultaneous findings, inaccessible keys
and a healthy replacement. Confirm metadata-only checks never touch a key
or attempt a download.
