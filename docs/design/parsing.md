# Bounded parsing before provider operations

[Design index](README.md) | [Encoding](encoding.md) | [Provider matrix](provider-parity.md)

Use a private, shared parsing layer for input framing, structural checks and
resource accounting. This is not a public ASN.1 toolkit. Use established
decoders and provider operations for cryptography. Keep it independent of
OpenSSL so a Windows-native build does not acquire an OpenSSL dependency.

## Common checks

- Bound file reads and decoded bytes, including PEM and decrypted content.
  Validate lengths with checked arithmetic before allocation or slicing.
  Enforce nesting and element limits while traversing, not after materializing
  the full object. Require complete consumption of a single input object.
- Dispatch by requested format and PEM label. Never reinterpret a failed
  encrypted-key load as an unencrypted key. A missing password must not
  trigger a provider prompt.
- Preserve the exact signed bytes. Inspect extension OIDs for duplicates,
  normalize serial representations at the boundary and bound CRL entry counts.
  Structural decoding alone does not validate a certificate or CRL.

## PKCS#12: one budget per load

[`PFXImportCertStore`](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-pfximportcertstore)
accepts a blob, password and flags, not the caller's work limits. A single
outer scan also cannot see parameters inside encrypted safes. Follow the
staged approach of [.NET's PKCS#12 loader](https://github.com/dotnet/runtime/blob/cb0d02446afbdd8820f4097752ddc5cf375ecf6b/src/libraries/Common/src/System/Security/Cryptography/X509Certificates/X509CertificateLoader.Pkcs12.cs).

1. Establish one budget from `pkcs12_loader_limits`. Check size, structure,
   declared algorithms and MAC parameters before invoking MAC verification.
   Verify integrity when present before processing protected contents.
2. For each safe, validate its parameters and charge its derivation work
   **before** asking the provider to decrypt it. Admit only supported
   algorithms whose costs can be bounded. Inspect the resulting contents
   under the same budget, including nested bags and encrypted private keys.
3. Count certificates, keys and attributes across the entire load. Check
   each key's derivation parameters before unwrapping it. Count retries
   against the same budget. Enforce per-operation and cumulative limits;
   a second safe does not get a fresh allowance.
4. Import checked certificates and keys through the selected backend and
   confirm associations using public keys. Do not pass the original unchecked
   envelope to a bulk importer or repeat unaccounted cryptographic work.
   Ignore storage hints, keep imports ephemeral and publish the collection
   only after all checks succeed.

Report malformed encodings as `invalid_data`, a budget violation as
`limit_exceeded` and an unenforceable profile as `not_supported`. Release
partial handles and clear passwords, temporary plaintext and private material
on all exits. Do not return a partial collection.

## Acceptance

For each bound test exactly at the limit and one over. Instrument provider
calls: a rejected outer MAC must not start MAC work, and an excessive inner
KDF must not start even when decoding the enclosing safe required legitimate
work. Include two individually acceptable safes whose sum exceeds the budget,
duplicate attributes, truncated input and a late association failure. Run
the same fixtures on both backends and check that no keys were persisted.
