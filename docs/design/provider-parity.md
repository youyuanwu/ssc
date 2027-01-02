# Provider behavior and conformance gates

[Design index](README.md) | [Provider selection](providers.md) | [Interoperability tests](interop.md)

These are acceptance requirements, not claims of implemented support. Use
identical inputs, explicit roots, intermediates, verification time, purpose
and revocation evidence to compare OpenSSL on Linux, OpenSSL on Windows and
the Windows-native backend. Native store contents and ambient trust are not
portable fixtures.

| Operation | SSC owns | Provider owns |
| --- | --- | --- |
| [PFX and PEM](parsing.md) | Framing, limits, algorithm admission, association and publication | Bounded cryptographic operations and key handles |
| [Hostname](identity.md) | One DNS/IP matcher with independently configurable wildcards and CN fallback | Decode certificate fields; validate the path and purpose separately |
| [Chain](validation.md) | Policy, normalized results, check coverage and final verdict | Build and validate a path against the configured roots |
| [Offline CRLs](revocation.md) | Select evidence, scope, freshness, issuer authorization and per-depth status | Verify signatures with the selected issuer key |
| [TLS](native-interop.md) | Snapshot lifetime, preparation and publication | OpenSSL context or Schannel credential acquisition |

## When to delegate to a provider

Start with the [bound provider](providers.md#dispatch-and-ownership). Use
its cryptographic operations, key handles and certificate decoders rather
than implementing equivalents in shared code. Put native calls and error
translation in the provider implementation, not the [SDK modules](modules.md#private-implementation-units).
Do not switch providers when an operation fails.

Keep [input limits and framing](parsing.md), portable policy and consistent
public errors in SSC. Before adding or replacing handwritten ASN.1, key
encoding or signature conversion code, identify the behavior the native
API must preserve. Compare exact output bytes and rejection cases on both
backends and, where applicable, against [.NET](interop.md). If a provider
normalizes the input or accepts a broader format, keep the smallest shared
check or field reader that preserves the contract.

For example, the provider reports a certificate's key algorithm and size.
The [public-key field reader](../../src/crypto/public_key.cpp) instead reads
the retained SPKI for both certificate-backed and generated keys. It returns
the BIT STRING payload and distinguishes absent parameters from DER NULL
(`05 00`). A native replacement must preserve those distinctions even for
an algorithm the provider can identify but cannot use for verification.
The application decides which fields identify a peer.

## Expected differences

- OpenSSL uses its configured trust paths on both systems. Windows named
  stores and Windows system trust are native-backend features. Do not switch
  providers when a root or key is missing.
- A valid signature from an ephemeral key does not guarantee Schannel can
  use it. Test the actual credential handoff separately from key access.
- Providers can choose different valid paths or stop on different errors.
  For a single-path fixture require the same policy verdict and failing
  category. Never interpret an incomplete result as proof that an offline
  revocation diagnostic was the only failure.
- A native cache hit is not caller-supplied evidence. The portable offline
  check must not depend on OS cache state. Platform-specific cache behavior
  belongs in separate integration tests.

## Required cross-provider cases

| Fixture | Required outcome |
| --- | --- |
| Plain PKCS#8 PEM pair; wrong key; encrypted key without password | Explicit plain import succeeds; wrong association fails; no prompting or retry |
| Encrypted PKCS#8 DER and PEM, empty or binary password | Cross-provider round trip; reject the wrong password, unsupported profiles and counts above 1,000,000; retain export policy |
| PFX exceeding a nested limit | Reject before the offending operation on all providers |
| CN-only server; DNS SAN mismatch with matching CN; partial wildcard | Only the first matches by default; disabling CN fallback rejects all three |
| Valid fixed path with current supplied CRLs | Trusted regardless of ambient revocation cache |
| Same path with only a warm native cache and no supplied CRLs | Unknown and untrusted under the offline default |
| Unavailable evidence plus expired intermediate or wrong name | Never eligible for an OpenSF offline-only exception |
| Revoked leaf with another issuer's good CRL | Revoked; unrelated evidence cannot clear it |
| Native handoff using another backend's snapshot | `provider_mismatch` before touching the active credential |

Test unsupported combinations as explicit failures, not skips. A backend
that cannot meet a required portable case does not pass that feature's
[parity gate](api-parity.md), even when it returns `not_supported` correctly.
