# Interoperability test plan

[Design index](README.md) | [API parity](api-parity.md) | [OpenSF migration](opensf.md)

Compatibility means agreeing on encoded data and explicit policy outcomes.
It does not require identical display strings, provider errors, store layouts
or chain choices when multiple paths are valid.
See [intentional differences](api-parity.md#intentional-differences) before
treating a different result as a regression.

Run the [provider parity cases](provider-parity.md) on each applicable
configuration. Keep the [module profile](modules.md) checks separate from
cryptographic conformance: a header consumer does not validate BMI compatibility.

## .NET 11 interoperability checker

Configure SSC with `SSC_BUILD_TESTS=ON`. The optional target runs
[Check.csproj](../../tests/dotnet/Check.csproj) with the .NET 11 SDK and builds a
[native probe](../../tests/dotnet/main.cpp) linked only to SSC. From
the SSC root in a Visual Studio developer shell:

```powershell
cmake --build build\windows-dev --target ssc_dotnet_check --parallel 2
```

The target runs all deterministic suites. The [checker README](../../tests/dotnet/README.md)
explains how to run individual suites, follow a PFX exchange, diagnose
protocol errors and add new checks. The read-only [Windows store comparison](#windows-system-stores),
[disposable CurrentUser key test](../../tests/dotnet/README.md#disposable-windows-keys)
and [isolated identity installation test](../../tests/dotnet/README.md#isolated-windows-identity-installation)
require explicit opt-in.

### Coverage

The [TLS suite](../../tests/dotnet/Tls.cs) compares issuer order and root
handling with .NET 11 for complete, partial, untrusted, expired and self-signed
paths. Linux uses `SslStreamCertificateContext.Create` offline. On Windows,
the factory can install intermediates in a CA store, so only the self-signed
case calls it directly. Other Windows cases use its offline `X509Chain`
settings and the selected backend's root rule. .NET verifies a signature
from the retained SSC target after releasing the original native inputs.

With the OpenSSL TLS adapter enabled, the same suite establishes the
[milestone 9 reference results](../../tests/dotnet/README.md#portable-tls-handshakes)
using real TLS 1.2 and 1.3 handshakes. Verify each server identity with the
SSC OpenSSL client, `SslStream` without a callback and a separate diagnostic
`SslStream` run. Compare decisions, observed policy errors and chain status
and check the managed certificate order. Linux
also exercises optional and required client authentication without named keys.

The [Schannel tests](../../tests/TlsSchannel.Test.cpp) check anonymous
client trust limits, provider rejection and ephemeral-key rejection without
writing keys. The additional in-memory SSPI handshake test is opt-in:

```powershell
build\windows-dev\tests\ssc_tls_schannel_test.exe --windows-keys
```

This creates and deletes two randomly named **CurrentUser Software KSP**
keys (RSA and P-256), not system store entries. It tests one-way and mutual
TLS, missing intermediates, Windows SSL name matching, Microsoft Application
Policies precedence, trust rejection and credential lifetime. Its reconnect
control requires Schannel session caching: the raw pair must resume before
testing each isolated endpoint against a warm peer. Windows CNG CI runs
both modes.

The [cross-provider check](../../tests/dotnet/README.md#windows-tls-handshakes)
is separate from context construction. Run `--windows-tls` with both adapters
to compare [native handshakes](../../tests/dotnet/TlsHandshake.cpp) against
[.NET SslStream](../../tests/dotnet/TlsHandshake.cs). The Windows endpoint
uses a disposable named CurrentUser key. Each case uses three fresh OpenSSL
sessions: SSC Schannel, default `SslStream` and diagnostic `SslStream`.
TLS records pass through memory BIOs and redirected pipes, not sockets.

The [discovery suite](../../tests/dotnet/Discovery.cs) compares AIA URI
enumeration with .NET and checks full-name CDP locations separately from
issuer names. Mixed-name cases check opaque non-URI choices, malformed
GeneralNames and UUID-sized method OIDs against .NET's AIA decoder.
It compares the exact DER and criticality of SSC-issued
extensions with .NET, including empty, duplicate and NUL-containing strings.

The [CRL suite](../../tests/dotnet/Crls.cs) builds full lists with .NET 11
`CertificateRevocationListBuilder` using RSA PKCS#1, RSA-PSS, P-256 and P-384.
It reloads SSC's DER and PEM exports, checks exact serial bytes, times,
reason presence, large CRL numbers and both forms of authority identifier.
The native probe distinguishes incompatible key families from wrong keys
of the same family, including a P-256 key with a P-384 signature. It also
rejects modified signatures and out-of-range RSA values without changing
the OpenSSL error queue. Native fixtures cover the Windows epoch boundary,
duplicate CRL numbers and unsupported indirect lists.

In reverse, .NET issues subordinate CA certificates for SSC-generated
public keys. SSC signs empty and populated lists with RSA PKCS#1, RSA-PSS
and P-256. .NET loads each result, compares the signed fields to its own
builder (including the issuer/serial fallback without SKI) and verifies
the original signature using the CA public key. No private key crosses
the pipe.

The [revocation suite](../../tests/dotnet/Revocation.cs) compares `X509Chain`
offline verdicts and per-depth flags for a disposable hierarchy without
cached evidence, with and without advertised CRL and OCSP URLs. .NET has
no per-build CRL collection. For supplied evidence the suite compares the
underlying path with `NoCheck`, then checks SSC's evidence selection,
diagnostics and trust against explicit expectations using .NET-signed lists.
On Linux, [cached root checks](../../tests/dotnet/CachedRevocation.cs)
also run .NET `Offline` with the same signed CRLs under a fresh temporary
home per list. These cover equivalent name encodings, future entries,
expired and not-yet-current lists, and omitted `nextUpdate`. A separate
leaf case gives the native child the same temporary `HOME` in which .NET
`Offline` sees a revoked leaf. SSC must report missing evidence without a
supplied list, use a supplied good list independently of the cache, and
report revocation when supplied the cached list explicitly. No system or
user store is modified.

The [hostname suite](../../tests/dotnet/Hostnames.cs) compares each provider
to `X509Certificate2.MatchesHostname` for all four combinations of wildcard
and CN fallback settings. It covers SAN precedence by type, ambiguous CNs,
literal CN comparison, trailing dots, wildcard depth, IPv4 and IPv6 forms,
empty and NUL-containing SAN entries, malformed SANs and invalid arguments.
Mixed SANs combine NUL-containing DNS names, a registered ID, a valid DNS
name and an IP address. Raw CN fixtures exercise unsupported string types,
invalid character sets and trailing versus interior NULs. VisibleString and
invalid UTF-8 CN fixtures run only on CNG because OpenSSL rejects those
certificates at load time. A malformed CN must not affect a DNS SAN match.
The probe also checks that each match leaves the OpenSSL error queue intact.

The [chain suite](../../tests/dotnet/Chains.cs) issues a disposable RSA
hierarchy and compares `X509Chain.Build` against each SSC provider at fixed
times. It checks verdicts, path DER, status and depth for a valid path,
missing issuer, bad signature, early and expired leaf, path length violation,
non-root trust entry and untrusted root. Four-certificate paths exercise
intermediates split across both stores and duplicate issuers. The checker
also covers missing `keyCertSign` and same-name issuer rotation with and
without an authority key identifier, including [provider differences](validation.md).
Crypt32 reports partial chains at path level; OpenSSL also identifies the
final available element.

Application policy comparisons cover client/server and private OIDs, multiple
required purposes, absent, empty and wildcard EKUs, root and intermediate
restrictions and their inherited error depths. They also check Microsoft
Application Policies precedence, opaque qualifiers, and the structure of
issuance policies, mappings, constraints and Inhibit Any Policy. Malformed
extensions are tested without a purpose and with matching and nonmatching
EKUs, including the combined error flags and affected certificate depth.

For system trust, both providers reject a disposable root supplied only in
`ExtraStore`. The OpenSSL child uses isolated default paths to check empty
settings, a mixed CA bundle, plain and hashed filenames, and valid PEM
certificates before a malformed suffix. Compare the resulting path to .NET
with the same root explicitly trusted. The probe also verifies that an
existing OpenSSL error survives evaluation. Empty custom trust must still
reject a system root.

The checker restores `System.Security.Cryptography.Pkcs` for .NET 11 and
exchanges `EnvelopedCms` messages in both directions. It checks two RSA
recipients (2048 and 3072 bits), both recipient identifier forms, DER set
ordering, embedded zeros, mixed line endings and empty content. It uses
explicit OAEP SHA-256 and rejects PKCS#1 v1.5 and OAEP SHA-1 inputs in SSC.
Each recipient must decrypt independently in both directions. .NET matches
recipient identifiers against certificates, not key sizes. The native tests
also exercise a stale key sharing an identifier, an unrelated malformed SKI,
an NCrypt usage denial and multi-block reads across providers.
The [CMS tests](../../tests/Cms.Test.cpp) and [Windows store tests](../../tests/WindowsStore.Test.cpp)
also compare the native calls used by OpenSF without linking its runtime.

The `SignedCms` exchange covers attached and detached binary data, RSA-PSS,
default RSA PKCS#1 and P-256 ECDSA with SHA-256. Each side verifies the
other's signature and compares the embedded signer certificate and content.
SSC rejects .NET messages with a missing certificate or multiple signers.
These checks intentionally use signature-only verification, not a trust
store. See [OpenSF signing differences](opensf.md#encrypted-and-signed-data).

The PFX checks use .NET `ExportPkcs12(Pbes2Aes256Sha256, ...)` and
`X509CertificateLoader.LoadPkcs12Collection` with `EphemeralKeySet`. They
compare certificate DER and key associations in both directions and sign
with the returned identity. `Pkcs12Builder` also exercises a shrouded key
inside an encrypted safe, exact MAC and cumulative PBKDF2 limits, mismatched
or multiple keys, TripleDES and SHA-1 rejection. Additional fixtures distinguish
null and empty MAC encodings, empty machine-key markers, multi-valued key
and certificate attributes, and an unsupported P-384 identity before and
after MAC verification. The file checks use a fresh temporary directory:
.NET verifies owner-restricted permissions, opens SSC's empty-password PFX
and encrypted combined PEM, and signs with both recovered keys. Other
exchanges use disposable test material over local child process pipes.

The signature checks generate disposable RSA-2048 and P-256 keys in .NET and
each enabled SSC provider. .NET uses `CopyWithPrivateKey` and signs through
the recovered key. SSC verifies that signature using the public certificate.
.NET then issues a new certificate for SSC's SPKI and checks its round trip.
SSC attaches the matching subject key, drops the original key wrapper and
signs through `get_private_key()`. .NET verifies with the issued certificate.
Both directions sign a binary message with an embedded
NUL and reject a different message. For the key interchange check, .NET
sends only its disposable test keys over the local child's redirected stdin
as PKCS#8 with embedded whitespace, RSA PKCS#1 or EC SEC1 PEM, and combined
certificate/key PEM. .NET `CreateFromPem` and SSC `load_combined_pem` read the
same combined input, certificate first for RSA and key first for EC. SSC checks
association, signing and denial of private re-export. The same exchange
uses .NET encrypted PKCS#8 PEM and SSC encrypted DER, matching the restored
SPKI in .NET. RSA exercises embedded NUL password bytes; P-256 uses an
explicit empty password and covers Windows CNG's signing KeyUsage attribute.
Do not use production
keys or log the pipe contents. The [signature profiles](crypto.md#signature-profiles) explicitly
select RSA-PSS, RSA PKCS#1 and DER ECDSA rather than platform defaults.

For each profile the checker also loads an SSC self-signed certificate and
compares it with .NET `CertificateRequest.CreateSelfSigned` using the same
key, subject, validity and extensions. It checks the subject, issuer, SPKI,
extension OIDs, criticality and raw values, positive serial, inner and outer
signature algorithms, and verifies the signature over the original signed
bytes. This is not a chain trust decision.

The checker then reads the public fixtures and compares every enabled provider
with `X509CertificateLoader`. [Empty subject](../../tests/empty-subject.pem)
and [personal name](../../tests/personal-name.pem) exercise subject and issuer
`SimpleName` fallbacks, repeated domain components, and `SN`/`G` labels.
The checker also compares
DER and PEM, SHA-256, padded serials, versions, signature OIDs, display
names, UTC instants, raw extensions, criticality and typed extension
fields. It compares the public key OID, `EncodedKeyValue.RawData`, presence
and exact bytes of `EncodedParameters`, RSA or EC bit length, SPKI DER from
`PublicKey.ExportSubjectPublicKeyInfo()`, the corresponding `PUBLIC KEY` PEM
and SHA-256 SPKI pin. For each certificate it also searches the set of distinct inputs by
SHA-256 and legacy SHA-1 thumbprints, serial number and validity at both endpoints.
Short SHA-256 hex and SHA-1 byte inputs must return no matches on both sides.
The legacy identifier is also compared directly with `.Thumbprint`. It compares
sorted SHA-256 IDs, not just match counts. A separate collection check compares
the index of an appended duplicate, the ordered IDs after removing its first
occurrence and the remaining count after range removal.
The checker sends .NET-generated PEM and PKCS#7 collections to SSC over
standard input, including unrelated text, invalid Base64, Unicode boundary
cases and a duplicate in the PEM case. It compares ordered PEM output
byte-for-byte and verifies rollback after a valid block followed by invalid
certificate DER. Before importing SSC's PKCS#7 DER and PEM back into .NET
and comparing sorted SHA-256 IDs, `AsnReader` checks DER `SET OF` ordering.
Ordinary .NET collection import alone would not detect an unsorted set.
Any missing, unexpected or differing field fails the command.
Text fields are compared as UTF-8 hex so separators and line endings survive
the line-oriented probe protocol. Display names can vary by OS and locale;
the reference CI job runs on Windows with both providers.

**Known Linux comparison failure:** for [bmp-name.pem](../../tests/bmp-name.pem),
the subject CN is a BMPString encoding `A` followed by U+00E9. SSC on both
providers and Windows .NET 11.0.1 return UTF-8 `41C3A9` for the `DnsName`
display fallback. Linux .NET 11.0.1 returns `41EFBFBD` (U+FFFD in place of
U+00E9). The full Linux aggregate therefore fails this field. The checker
still reports the discrepancy; do not use display output for
[TLS identity verification](validation.md#tls-peer-validation).

To compare another public certificate after building the probe:

```powershell
dotnet run --project tests\dotnet -- build\windows-dev\tests\ssc_dotnet_probe.exe --suite certificates server.pem
```

Use single public certificates only. No caller-supplied private keys,
system stores or trust decisions are involved. The checker normalizes .NET local validity dates
to UTC and requests SHA-256 explicitly. The native [strict framing tests](../../tests/X509.Test.cpp)
intentionally reject trailing data and multiple objects even where the
platform .NET loader accepts them.

## OCSP reference observations

This was a one-off .NET 11.0.1 experiment, not an SSC feature or CI
requirement. The [scope decision](revocation.md#ocsp-scope) separates
URI discovery, response validation, TLS stapling and retrieval.

Use a disposable root and directly issued server leaf, custom root trust,
`EndCertificateOnly`, no issuer downloads, no resumption and no AIA or CRL
URLs. An OpenSSL 3.0.13 server exchanged TLS records over pipes. Run each
case without a callback and with a diagnostic callback preserving the
default decision. Check the requested protocol, negotiated leaf, chain
status and an application record on success. Eight cases covered absent,
fresh good, fresh revoked, unknown, another certificate, expired good,
expired revoked and good without `nextUpdate`.

| Evidence with revocation checking enabled | Fresh good | Fresh revoked | Expired revoked | Good without `nextUpdate` |
| --- | --- | --- | --- | --- |
| Linux, isolated .NET cache, TLS 1.2 or 1.3 | Accept | Revoked | Unknown | Unknown |
| Linux, staple only, TLS 1.2 | Unknown | Unknown | Unknown | Unknown |
| Linux, staple only, TLS 1.3 | Accept | Revoked | Revoked | Accept |
| Windows build 26300, staple requested, TLS 1.2 or 1.3 | Accept | Revoked | Unknown | Accept |

`Unknown` means rejection with `RevocationStatusUnknown`, also
`OfflineRevocation` on Linux. Absent, unknown, wrong-certificate and
expired-good responses all gave that outcome. `NoCheck` accepted the
otherwise valid leaf; it did not establish good revocation status.

- **Linux (192 handshakes):** `Offline` and `Online` agreed in these
  URL-free cases. The TLS 1.2 server flight contained the exact OCSP
  response in `CertificateStatus`. OpenSSL 3.0.13
  [verifies the certificate](https://github.com/openssl/openssl/blob/openssl-3.0.13/ssl/statem/statem_clnt.c#L1870)
  before processing that [separate message](https://github.com/openssl/openssl/blob/openssl-3.0.13/ssl/statem/statem_clnt.c#L308).
  TLS 1.3 carries the status in a certificate entry, available during
  [.NET's verification hook](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/Common/src/Interop/Unix/System.Security.Cryptography.Native/Interop.OpenSsl.cs#L1195).
- **Windows (128 handshakes):** setting only `CertificateChainPolicy.RevocationMode`
  to `Offline` enabled the [chain check](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs#L1248),
  but the server saw no status request and all eight cases were unknown.
  The table shows the result with `CertificateRevocationCheckMode` also
  set to `Offline`. The [Schannel credential flags](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStreamPal.Windows.cs#L440)
  depend on that separate option. The Windows runs tested neither online
  retrieval nor a prepopulated Windows cache.

These observations are version-specific. Requesting a staple, receiving
it and having it available at validation time are separate checks.

## Windows system stores

Run this separate, opt-in comparison with the Windows-native provider
enabled, after building the probe:

```powershell
dotnet run --project tests\dotnet -- build\windows-dev\tests\ssc_dotnet_probe.exe --windows-stores
```

SSC and .NET open existing `Root` and `CA` stores read-only for CurrentUser
and LocalMachine. The check compares counts, a digest of the sorted SHA-256
thumbprints (including duplicates) and the number of matches for the first
sorted thumbprint in each nonempty store. For each current-user root and CA
certificate, compare the system trust verdict and aggregate status with .NET.
Empty custom trust must reject the system's trusted roots. No individual
certificates or thumbprints are printed. The stores can change between reads, so this is
not part of the deterministic fixture suite. The [mutation tests](../../tests/WindowsStore.Test.cpp)
use a private Crypt32 collection backed by memory, never a real personal
or trust store.

The separate `--windows-identities` check writes only to newly registered
`SSC-Test-<GUID>` CurrentUser stores. It exercises SSC and .NET installation
in both directions, direct `NCryptOpenKey` with the stored provider info,
renewal with a recovered signer, duplicate rejection, signing, RSA CMS
decryption and removal without deleting the key. After explicit key deletion
it verifies that a stale signer cannot publish an entry. It also imports
.NET PFX and encrypted PEM identities, checks destination usage and export
policy, and verifies collision handling and rollback. The custom store name
is test-only.

## Implementation references

Compared against `dotnet/runtime` v11.0.1:

- [PEM block selection](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/PemEncoding.cs)
  is separate from certificate decoding. SSC follows the collection behavior
  without relaxing its single-certificate loader. PKCS#7 export uses
  [OpenSSL partial SignedData](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/native/libs/System.Security.Cryptography.Native/pal_pkcs7.c)
  or [Crypt32 CertSaveStore](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/StorePal.Windows.Export.cs).
  Native bulk decoders `d2i_PKCS7` and `CryptQueryObject` also accept
  SignedData with a payload. SSC checks the certificates-only envelope and
  applies each member's limits before calling its native X.509 decoder.
- [OpenSslCachedSystemStoreProvider](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslCachedSystemStoreProvider.cs)
  uses `stat` to follow links to regular files and deduplicates certificates.
  SSC also follows file links and loads multiple public certificates from
  PEM bundles. Its [directory stores](stores.md#directory-stores) select
  specific suffixes, do not assign trust or load user-store PFX files, and
  report candidate failures rather than silently returning an incomplete set.
- [X509Store](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509Store.cs)
  returns a fresh certificate collection. Unlike the [.NET Windows store](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/StorePal.Windows.cs),
  SSC's memory store rejects duplicate DER rather than replacing an entry,
  and reports absent removals.
- Like [.NET's Windows store opener](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/StorePal.Windows.Import.cs),
  SSC uses `CERT_STORE_PROV_SYSTEM_W` and `CERT_STORE_CTRL_AUTO_RESYNC`.
  SSC always requests existing stores and reports refresh setup failures.
- [FindByThumbprint](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509Certificate2Collection.cs)
  hashes each certificate's DER with the requested algorithm. Like the
  [managed finder](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/ManagedCertificateFinder.cs),
  SSC compares unsigned serials and includes both validity endpoints.
  SSC uses serial bytes instead of interpreting text as both hex and decimal,
  and compares encoded distinguished names instead of display strings.
- [Windows one-shot hashing](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/HashProviderDispenser.Windows.cs#L120)
  uses pseudo-handles when available. [Incremental CNG](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/HashProviderCng.cs#L38)
  uses cached algorithm handles and reusable hash objects. SSC can use
  pseudo-handles for both because it requires modern Windows.
- [Unix hashing](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/native/libs/System.Security.Cryptography.Native/pal_evp.c#L85)
  reinitializes the digest context. Its one-shot helper creates a temporary
  context; SSC uses OpenSSL 3's `EVP_Q_digest` directly.
- [Windows certificate loading](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/X509CertificateLoader.Windows.cs#L13)
  pins a span for `CryptQueryObject`. SSC instead checks single-object framing
  and passes the DER span to `CertCreateCertificateContext`, which owns its
  copy. Like the [.NET OpenSSL reader](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/OpenSslX509CertificateReader.cs#L530),
  SSC can retrieve an individual extension without materializing the collection.
- [Windows names](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/libraries/System.Security.Cryptography/src/System/Security/Cryptography/X509Certificates/CertificatePal.Windows.cs#L399)
  use `CertGetNameString`. [Unix names](https://github.com/dotnet/runtime/blob/ee358105ac01d75539f3b08a5afd8230664af4ff/src/native/libs/System.Security.Cryptography.Native/openssl.c#L449)
  use OpenSSL name entries, native UTF-8 conversion and alternative names.
  SSC checks for duplicate or malformed alternative names before querying
  individual DN attributes. Shared display formatting preserves multi-valued
  RDN order across providers.

## Test configurations

| Job | Configuration | Required evidence |
| --- | --- | --- |
| Native SSC | OpenSSL on Linux and Windows, Windows-native CNG, Windows dual-provider | Run the same [bext-ut cases through CTest](cmake.md); unsupported capabilities fail explicitly. No .NET or OpenSF checkout required. |
| Installed consumer | Clean prefix, headers, named modules and mixed translation units | Same objects can cross translation units. Also test headers with scanning off and no `modules` component requested. |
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
| Offline CRLs | Exchange signed CRLs with .NET's builder. Test SSC's supplied-only mode separately; .NET exposes no equivalent CRL collection on `X509ChainPolicy`. [OCSP is deferred](revocation.md#ocsp-scope). |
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
explicit expected result, not a skipped assertion. For example, the native
tests check SSC's requirement for ASCII hostnames separately from .NET's
broader input grammar.
