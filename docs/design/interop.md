# Interoperability test plan

[Design index](README.md) | [API parity](api-parity.md) | [OpenSF migration](opensf.md)

Compatibility means agreeing on encoded data and explicit policy outcomes.
It does not require identical display strings, provider errors, store layouts
or chain choices when multiple paths are valid.

Run the [provider parity cases](provider-parity.md) on each applicable
configuration. Keep the [module profile](modules.md) checks separate from
cryptographic conformance: a header build does not validate BMI compatibility.

## Test configurations

| Job | Configuration | Required evidence |
| --- | --- | --- |
| Native SSC | OpenSSL on Linux and Windows, Windows-native CNG, Windows dual-provider | Run the same [bext-ut cases through CTest](cmake.md); unsupported capabilities fail explicitly. No .NET or OpenSF checkout required. |
| Installed consumer | Clean prefix, headers, named modules and mixed translation units | Same objects can cross translation units. Test a module-disabled installation too. |
| .NET exchange | SSC writes, .NET reads; .NET writes, SSC reads | Record runtime, OS, provider, profile and fixture ID for each direction. |
| OpenSF adapter | Existing and adapted implementations with equivalent isolated inputs | Compare observable behavior, including errors, selection and ordering. |

Generate disposable test keys and an isolated root, intermediate, two leaf
renewals and an unrelated issuer. Use a fixed verification time, explicit
trust anchors, pinned algorithms and offline evidence. Keep private material
out of source control and logs. Never install test roots into system trust.

## Shared cases

| Area | Compare or assert |
| --- | --- |
| DER, PEM and SPKI | Original certificate DER, SHA-256 fingerprint, SPKI, serial and typed extensions. Include non-ASCII names, IPv6 and long serials. |
| Collection and PFX | Compare certificate sets for PKCS#7, order for PEM, and matching public keys for PFX. Exercise multiple identities, wrong passwords and import limits. |
| Key interchange | Read a legacy `.prv` and combined PEM. Test all [plain key formats](encoding.md), encrypted imports, no prompts and policy-gated export. |
| Signing and issuance | Cross-verify CSR and certificate signatures, SANs, EKU and constraints. Reject altered bytes and an unapproved CA request. |
| Chains and identities | Compare trust, failure categories and depth with the same roots and purpose. Exercise hostname mismatch, overlapping issuer pins and an expired intermediate. |
| CRLs and OCSP | Exchange signed CRLs with .NET's builder. Use an isolated responder for online cases. Test SSC's supplied-only mode separately; .NET exposes no equivalent CRL collection on `X509ChainPolicy`. |
| Native TLS | Exercise [client and server bindings](native-interop.md), lifetime across rotation, wrong-provider rejection and explicit Schannel key persistence requirements. |
| CMS | Decrypt in both directions, verify attached and detached signatures, and compare recovered binary content including nulls and line endings. |
| OpenSF | Compare `My` resolution, primary/secondary ordering, key access, expiry warnings and legacy UTF-16/Base64 values. Verify failed refresh retains the previous usable identity. |

Do not compare randomized ciphertext, PFX bytes or signature bytes for
equality. For byte-dependent legacy consumers, compare the actual downstream
result before switching paths. Run mismatched-provider and unavailable-backend
cases without falling back. Keep system-trust smoke tests separate from the
deterministic fixture suite.

## Recording support

For each [parity entry](api-parity.md), record the passing test and provider
matrix before marking it supported. An intentional difference needs an
explicit expected result, not a skipped assertion. For example, use .NET's
`allowCommonName: false` for portable hostname comparisons, then separately
test the legacy opt-in.
