# SSC interoperability checks against .NET 11

The checker runs two programs. A C# runner uses .NET's cryptography APIs
as a reference. A C++ child process (the **probe**) calls SSC using each
enabled provider. They exchange data over local pipes, so neither program
needs to load the other's libraries.

For public certificates the runner compares individual fields. For randomized
outputs such as signatures and PFX files, each side reads what the other
produced and checks the result, not whether the encoded bytes are identical.
The chain suite uses disposable roots. The opt-in Windows store check
also compares trust in an existing root without installing certificates.

## Run the checks

Run these examples from the **SSC repository root**, not this directory.
Use an x64 Visual Studio developer shell with the .NET 11 SDK and the
[SSC build prerequisites](../../README.md). The `windows-dev` preset enables
tests and both CNG and OpenSSL. The first run restores
`System.Security.Cryptography.Pkcs` for [Check.csproj](Check.csproj).

```powershell
cmake --preset windows-dev
cmake --build build\windows-dev --target ssc_dotnet_check --parallel 1
```

The [CMake target](../CMakeLists.txt) builds `ssc_dotnet_probe` and runs
all eleven deterministic suites with the seven public fixtures in [tests](..).
To rerun one suite, use the built probe:

```powershell
$probe = 'build\windows-dev\tests\ssc_dotnet_probe.exe'
dotnet run --project tests\dotnet -- $probe --suite pkcs12
dotnet run --project tests\dotnet -- $probe --suite chains
dotnet run --project tests\dotnet -- $probe --suite hostnames
dotnet run --project tests\dotnet -- $probe --suite crls
dotnet run --project tests\dotnet -- $probe --suite discovery
dotnet run --project tests\dotnet -- $probe --suite revocation
dotnet run --project tests\dotnet -- $probe --suite tls
dotnet run --project tests\dotnet -- $probe --suite certificates tests\certificate.pem tests\authority.pem
```

`dotnet run` rebuilds the C# project, **not the C++ probe**. After a native
change, rebuild `ssc_dotnet_probe` or rerun `ssc_dotnet_check`. Passing
certificate paths without `--suite` runs all eleven suites with those fixtures.
Supply only public certificates, one per file.

| Suite | What it checks | Implementations |
| --- | --- | --- |
| `certificates` | Metadata, extensions, searches, collections, PEM and PKCS#7 | [C#](Certificates.cs) / [C++](Certificates.cpp) |
| `chains` | Offline system and custom trust, application policy and EKU, mixed issuer stores, rotation, verification time, path order and rejection statuses | [C#](Chains.cs) / [C++](Chains.cpp) |
| `hostnames` | DNS and IP SANs, wildcard and CN settings, malformed names and extensions | [C#](Hostnames.cs) / [C++](Hostnames.cpp) |
| `crls` | Bidirectional CRL signing, inspection, signature verification, serial lookup, DER and PEM interoperability | [C#](Crls.cs) / [C++](Crls.cpp) |
| `discovery` | AIA method filtering, CDP full-name URIs, raw DER and criticality in both directions | [C#](Discovery.cs) / [C++](Discovery.cpp) |
| `revocation` | Offline status and scope against .NET, supplied CRLs, issuer authorization, time boundaries, conflicting evidence and [Linux cached CRLs](CachedRevocation.cs) | [C#](Revocation.cs) / [C++](Chains.cpp) |
| `tls` | Offline local identity, key retention, ordered issuers, root handling and [live TLS verification](#portable-tls-handshakes) when the OpenSSL TLS adapter is enabled | [C#](Tls.cs) / [C++](Tls.cpp) |
| `enveloped` | CMS encryption and decryption with two RSA recipients | [C#](Enveloped.cs) / [C++](Enveloped.cpp) |
| `signatures` | Key interchange, raw signatures and self-signed certificates | [C#](Signatures.cs) / [C++](Signatures.cpp) |
| `signed` | Attached and detached CMS signatures | [C#](Signed.cs) / [C++](Signed.cpp) |
| `pkcs12` | PFX exchange, key association, PFX and encrypted PEM files, resource limits and rejection cases | [C#](Pkcs12.cs) / [C++](Pkcs12.cpp) |

The chain suite compares [self-signed anchor rollover](../../docs/design/validation.md#self-signed-anchor-rollover)
in both orders using public-only certificates. It distinguishes same-key
renewal, a new key under the same subject, and a distinct subject, with
and without authority key identifiers. Windows .NET uses Crypt32 even when
the SSC probe tests OpenSSL. For ambiguous pairs the probe also runs
[OpenSSL directly](../OpenSSLAnchors.cppm) to identify which anchor is
trusted rather than assuming a fixed order. Linux .NET must agree with
that verdict; Windows .NET must trust both configured anchors.

The chain suite sets `SSL_CERT_FILE` and `SSL_CERT_DIR` only for its native
child, checking empty paths, mixed bundles, plain PEM files, hashed names
and preservation of the caller's OpenSSL error queue.
No machine or user trust settings are changed.

The [Windows store check](Stores.cs) is separate. Its [native half](Stores.cpp)
requires CNG. Both sides open existing `Root` and `CA` stores read-only for
CurrentUser and LocalMachine. The checker compares system trust and status
flags for each current-user root and CA certificate, and verifies that empty
custom trust rejects trusted system roots. Store contents can change between reads, so
this is never part of the default run.

```powershell
dotnet run --project tests\dotnet -- $probe --windows-stores
```

### Portable TLS handshakes

With `SSC_ENABLE_TLS_OPENSSL=ON`, `--suite tls` also connects .NET 11
[`SslStream`](TlsHandshake.cs) to the [SSC OpenSSL endpoint](TlsHandshake.cpp)
over redirected process pipes and memory BIOs. No sockets, persistent keys or
system trust changes are needed. Other providers run the context checks only.

For each TLS 1.2 and 1.3 server certificate, SSC's OpenSSL client and
`SslStream` independently verify the same server DER, target, trust anchors
and requested purpose. Each uses fresh connections. The probe checks the
decision, TLS error flags and chain status against .NET. Name and chain
failures must agree even when both occur on the same connection.

Each .NET case runs twice with resumption disabled. The first run uses the built-in decision without a
callback. The second checks `SslPolicyErrors`, aggregate chain status and
the ordered DER path in a callback. `accept-combined-errors` accepts the
specific combination of name mismatch and partial chain, but the same SSC
policy must reject `expired-untrusted` when the leaf is also expired.
`accept-critical` checks that an unsupported critical extension reaches
both callbacks, including Crypt32's extra `InvalidExtension` bit. The
default must reject all these fixtures. Success also requires the
requested protocol, authentication mode and an encrypted application record.

- Windows and Linux clients check a trusted server, CN-only fallback, DNS
  SAN precedence, dotted DNS and IP targets, wrong hostname, empty custom
  trust, simultaneous name and trust errors, missing intermediate, expired
  and future leaves, a client-only issuer and a conflicting application
  purpose. The last case requests client authentication for a server-only leaf.
  Linux also compares rejection of a numeric DNS SAN for an IP target;
  Windows `SslStream` can accept that form, while SSC always requires an IP SAN.
- Linux also runs `SslStream` as a server with an ephemeral identity. It
  distinguishes an absent optional client certificate from a missing required
  one and checks trusted and untrusted mutual TLS. On Windows a server
  identity requires the separate opt-in check below.

### Windows TLS handshakes

**This opt-in check creates and deletes two disposable CurrentUser Software
KSP keys.** It requires the `windows-dev` probe with both TLS adapters and
Windows 11 or Server 2022 or newer with TLS 1.2 and 1.3 enabled. The normal
aggregate target does not run it. Dual-provider Windows CI opts in explicitly.

```powershell
dotnet run --project tests\dotnet -- $probe --windows-tls
```

The provider header identifies the **client**. This suite fails unless
both `cng` and `openssl` appear exactly once. For each case, the
[native probe](TlsHandshake.cpp) connects the two SSC bindings. The
[managed runner](TlsHandshake.cs) then replaces the Schannel endpoint with
`SslStream` for both the default and diagnostic runs described above.
Each run must match its expected decision. When negotiation reaches
Schannel verification, also compare the peer DER, `SslPolicyErrors` and
aggregate chain status against the managed diagnostic run.

The RSA server and P-256 client switch providers. Windows uses overlapping
self-signed renewals with a fresh named key. The runner independently ranks
the .NET certificates by validity, descending expiry and SHA-256, including
equal expiries, then compares every selected DER. The probe starts with the
older identity, refreshes to the preferred renewal and verifies that a repeat
scan is unchanged. For each protocol the probe switches from the original
to the renewed server in one-way and mutual TLS, and from the original to
the renewed client in mutual TLS. OpenSSL fixes the protocol version and
checks the presented DER; neither native endpoint may resume a session.
This tests SSC policy, not implicit selection by
`SslStream`. The OpenSSL endpoint generates its own
non-exportable key and sends its public key for .NET to issue a leaf under
a disposable intermediate. No private key crosses the pipes. Only public
certificates, key names, case settings and TLS records are exchanged. No
network sockets or system certificate store writes are needed. The probe
also checks a change to an isolated OpenSSL trust bundle: the refreshed
client accepts the server while the previous snapshot still rejects it.
As with
the [key checks](#disposable-windows-keys), let cleanup finish.

The matrix covers one-way and mutual authentication, Any EKU, wrong host
and untrusted clients and servers. Windows clients additionally check an
optional certificate request without a client identity, simultaneous name
and trust errors, a missing intermediate, Microsoft Application Policies
overriding EKU, wildcard and trailing-dot CNs, an IP CN alongside a DNS SAN,
bracketed and zero-scope IPv6, and a 253-byte DNS name with trailing dots.

### Disposable Windows keys

**This opt-in check writes to the CurrentUser Software KSP.** Run it only
with permission to create and delete disposable keys. It does not modify
certificate stores or use machine keys. The aggregate target never runs it.

```powershell
dotnet run --project tests\dotnet -- $probe --windows-keys
```

[SSC](WindowsKeys.cpp) creates non-exportable RSA and P-256 keys, rejects
duplicate creation, releases the original handles and reopens by name.
[.NET](WindowsKeys.cs) checks the persisted properties and public keys.
Both sides verify signatures; SSC also decrypts CMS with the reopened RSA
key. .NET creates fixed and generic ECDSA/ECDH fixtures, including both
`nistP256` and `secp256r1`. SSC must reject agreement-only keys, P-384 and
`secp256k1` (also 256 bits).

For the SSC-created RSA and P-256 fixtures, deletion must fail while the
handle is shared. SSC then deletes the reopened key and .NET confirms
absence. SSC then tests sequential name reuse with the same algorithm and
with the other algorithm (RSA to P-256 and vice versa). Each stale deletion
must report `key_mismatch` and leave the replacement intact. .NET checks
the algorithm and verifies absence after SSC deletes each replacement.
This does not test or guarantee atomic deletion during concurrent rotation.

The runner prints each fresh test name before creation. During cleanup it
checks the CurrentUser scope, name and original public key before deleting
through the verified handle, then checks that the key is absent. If the
identity differs, it refuses deletion. Avoid forcibly terminating the run:
interruption before the public key is recorded can leave a test key behind.

### Isolated Windows identity installation

**This opt-in check creates disposable CurrentUser stores and named keys.**
Run only with permission to create and delete both. It never writes to
`My`, `Root`, `CA` or LocalMachine. The normal target does not run it.

```powershell
dotnet run --project tests\dotnet -- $probe --windows-identities
```

[.NET](WindowsIdentities.cs) registers a fresh `SSC-Test-<GUID>` store
with create-new semantics and creates a matching disposable RSA or P-256
key. [The probe](WindowsIdentities.cpp) opens that existing store through
an internal adapter, not a public arbitrary-store API. For both algorithms
it imports .NET PFX and encrypted PKCS#8 PEM identities. It rejects a
non-exportable source and an occupied container, then forces rollback by
installing over a public entry. .NET checks that the rollback key is absent,
the original key is unchanged and a successful import yields the expected
non-exportable signing key. PEM imports exercise a 259-unit UTF-16 container
name ending in a surrogate pair. Cleanup verifies public identity before deleting
the imported containers.

For the existing named key, the probe checks scope and
duplicate rejection, installs the association, reopens it and tests RSA CMS
decryption. .NET verifies a signature and reinstalls the identity. For both
installers, SSC checks direct NCrypt reopening from the stored properties
and installs a renewal using the recovered key. A certificate-derived
signer cannot delete the container. SSC removes the certificate
and signs with the retained key. The runner verifies the key survived
removal, then deletes it. A final import must fail with `key_not_found` and
leave the store empty. Cleanup checks that both the key and store are gone.
Avoid interrupting cleanup.

## How an exchange works

[Program.cs](Program.cs) selects the suites. For `signatures`, `signed` and
`pkcs12`, [Identity.cs](Identity.cs) generates a disposable issuer for each
profile: RSA-PSS (`rsa`), RSA PKCS#1 (`pkcs1`) and P-256 ECDSA (`ec`).
[Probe.cs](Probe.cs) starts the native executable for each suite/profile,
or once per primary certificate for `certificates`. [main.cpp](main.cpp)
dispatches the suite once per available provider in that process.

For example, `pkcs12/ec (cng)` identifies one exchange:

1. .NET sends the public issuer certificate. [SSC](Identity.cpp) generates a
   P-256 key and sends its public key as SubjectPublicKeyInfo (SPKI).
2. .NET issues a leaf certificate for that SPKI. SSC attaches its private key.
3. .NET exports a PFX containing the **issuer's** private key and the public
   leaf. SSC imports it and checks which certificate has the key.
4. .NET sends a fresh temporary directory. SSC writes a leaf-only PFX with
   an empty password and a combined encrypted PEM. .NET checks permissions,
   loads both files, verifies signing and removes the disposable fixtures.
5. SSC exports the reverse pairing: the **leaf's** private key and the public
   issuer. .NET verifies the MAC, imports with `EphemeralKeySet`, checks both
   certificates and signs with the recovered key.
6. .NET sends additional fixtures for SSC to accept or reject. A successful
   provider exchange ends with `done` before the next provider starts.

### Pipe protocol

The [C# runner](Probe.cs) and [C++ probe module](Probe.cppm) use **named,
ordered** messages. The probe writes one line at a time to stdout. The runner
replies on the probe's stdin only after seeing the expected request.

| Probe stdout | Meaning |
| --- | --- |
| `provider=cng` or `provider=openssl` | Start a provider exchange. |
| `?name` | Request input. The runner writes UTF-8 text followed by a NUL byte. Binary inputs are hex-encoded first. |
| `name=value` | Return a field to the runner. Binary results use hex. |
| `end-fields` | End the variable-length certificate field list. |
| `done` | All native checks for this provider passed. |

For `chains`, each case sends `verification-time` as Unix seconds, `trust-mode`
(`System` or `CustomRootTrust`), the `application-policy` OIDs, the `root`
and `extra` lists and a `leaf` certificate. An empty field
ends each list; an empty `verification-time` ends the provider's cases.
Only public DER certificates cross the pipe for this suite.

`revocation` uses the same exchange, adding `revocation-mode`, `revocation-flag`
and a list of DER `crl` values terminated by an empty field before `leaf`.
Each element also returns `revocation` (status or unknown reason, optionally
followed by `:` and the zero-based evidence index). Without supplied evidence
the reference uses .NET `Offline`. For SSC's explicit CRL collection, the
reference checks the underlying path with `NoCheck` and the runner asserts
the expected outcomes from the signed fixtures separately.

On Linux the suite also checks `EntireChain` on a root against .NET 11
`Offline` using the identical signed CRL. Each reference process gets
a fresh temporary `HOME` containing only its test data, so neither a
previous cache entry nor a machine trust change is needed. The cache
filename follows .NET 11 `OpenSslCrlCache` for the fixed `CN=SSC Root`
issuer and distribution point. For a directly issued leaf the suite gives
both the .NET reference and the SSC probe the same isolated `HOME`.
The reference must see the cached revocation. SSC must report
`missing_evidence` without supplied lists, `good` with only a fresh good
list, and `revoked` with the identical cached CRL supplied over the pipe.
This tests evidence isolation, not network retrieval.

For `hostnames`, send a public DER `certificate` followed by `hostname`
fields. An empty hostname ends the list; an empty certificate ends the
provider. Each `matches` response gives four outcomes: defaults, no wildcards,
no CN fallback, neither. `1` and `0` mean match and mismatch; `I` and `E`
mean invalid input and certificate decoding error (SAN or CN). The probe
checks OpenSSL error queue preservation on each call, including failures.

For `tls`, send a PEM `leaf`, disposable `pkcs8` key, and the empty-terminated
`root` and `extra` DER lists. Read `target`, its `signature`, `count` and that
many `certificate` fields. An empty `leaf` ends the exchange. The Windows
reference avoids [implicit CA store writes](../../docs/design/interop.md#coverage).

For `discovery`, send a public DER `certificate`. Read `aia` and `cdp`,
send the `method` OID, then read hex-encoded URI fields through `end-fields`.
Send `issue=yes` to receive an
SSC `issued` certificate for comparison, or `no` for inspection-only cases.
After an empty `certificate`, send `malformed` certificates with invalid
names in both extensions. An empty `malformed` ends the exchange.

For `crls`, send a signed DER `crl`, the public `issuer` and a same-name
`wrong-issuer` and an `incompatible-issuer` from the other key family.
The probe checks signature verdicts and errors and returns DER, PEM,
issuer and authority identifiers, CRL number, update times and the entries
in order. An empty `crl` starts the reverse checks. For RSA PKCS#1, RSA-PSS
and P-256, the probe sends `spki`, receives a subordinate CA certificate
in the existing `leaf` field and returns `signed-crl`. The runner compares
the signed fields with .NET and verifies the signature.

Keep stdout reserved for the protocol. Send native diagnostics to stderr.
Never log pipe contents or put private material on the command line. Use
only disposable test keys.

## Debug or extend a suite

If a check fails, look for the last suite/profile and provider label, then
read the native stderr diagnostic or managed exception. An unexpected marker
usually means a stale probe or a different message order on the two sides.
The runner also rejects duplicate providers, no providers and nonzero probe
exits. Certificate mismatches report the fixture, provider and field.

To add a case, edit the paired files in the table. Match each call in order:

| C# | C++ |
| --- | --- |
| `probe.Send("leaf", pem)` | `read_text("leaf")` |
| `probe.Send("key", privatePem)` | `read_key("key")` (bounded secure buffer) |
| `probe.Send("pfx", bytes)` | `read_bytes("pfx")` |
| `probe.ReadBytes("pfx")` | `send("pfx", bytes)` |

For a new identity suite, add its callback to `IdentitySuites` in
[Identity.cs](Identity.cs) and update the usage text in [Program.cs](Program.cs).
Declare the native entry point in [Probe.cppm](Probe.cppm), dispatch it in
[main.cpp](main.cpp) and add the C++ source to [CMakeLists.txt](../CMakeLists.txt).
The SDK project includes new C# files automatically. Run the suite alone,
then the aggregate target to check that it works independently.

See the [interoperability test plan](../../docs/design/interop.md) for
coverage details and [API parity](../../docs/design/api-parity.md) for
intentional differences from .NET.
