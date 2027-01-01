# Native TLS handoff

[Design index](README.md) | [Credential rotation](tls.md) | [Provider matrix](provider-parity.md)

The [offline certificate context](tls.md) prepares a role-neutral local
identity. The optional OpenSSL binding is available on Linux and Windows,
Schannel on Windows only. Native types stay out of `ssc.tls`.

| Module / header | CMake library | Prepared object |
| --- | --- | --- |
| `ssc.tls.openssl` / `<ssc/tls/openssl.hpp>` | `ssc::tls_openssl` | `ssc::tls::openssl::binding` owns an `SSL_CTX` |
| `ssc.tls.schannel` / `<ssc/tls/schannel.hpp>` | `ssc::tls_schannel` | `ssc::tls::schannel::binding` owns an SSPI credential handle |

Both follow the [dual-interface convention](modules.md). Native consumers
include their SDK headers for the native names and functions they use.
Importing `ssc.tls` alone never imports either adapter.

## Preparation and lifetime

`binding::prepare(context, role::client)` or `binding::prepare(context, role::server)`
selects the local role and
returns `ssc::result<binding>`. The move-only binding retains the
local identity, peer trust snapshot, provider
state and native resources. Reject a wrong backend (`provider_mismatch`),
wrong purpose, inaccessible key or unsupported option before publication.
There is no private key export/reimport step. Hand native handles only to
trusted code: a consumer with access to an `SSL_CTX` can also access its
OpenSSL key. SSC's key export policy controls SSC APIs, not external SDK calls.

`native_handle()` borrows from the binding. The caller must not free or
reconfigure it. Retain the binding for every connection using that generation.
For [explicit rotation](tls.md#explicit-refresh), keep the result of
`current()` for each connection. The provider prepares a replacement before
publication; failed candidates do not change the active generation.

### OpenSSL (Linux and Windows)

The [binding](../../src/openssl/openssl_tls.cpp) creates a fresh client or
server context, checks the leaf's [TLS purpose](#peer-verification), and
installs the leaf, its actual key and ordered intermediates with
[`SSL_CTX_use_cert_and_key`](https://docs.openssl.org/3.4/man3/SSL_CTX_use_certificate/).
It checks the key association and disables automatic chain augmentation.
Peer trust anchors do not become outgoing certificates. The borrowed
`SSL_CTX*` is for `SSL_new`; free connections before the final binding.
The [in-memory handshake tests](../../tests/TlsOpenSSL.Test.cpp) check
one-way and mutual authentication, missing intermediates, Any EKU, hostname
and trust errors, and a live connection after a failed replacement.

The adapter publicly links `OpenSSL::SSL` and its matching `OpenSSL::Crypto`.
Require one compatible loaded OpenSSL instance across SSC and the consumer.
Do not exchange handles between independent static copies or different
runtimes. A version number alone cannot establish instance identity.

### Schannel (Windows)

The [binding](../../src/windows/windows_tls.cpp) uses `SCH_CREDENTIALS`
and `AcquireCredentialsHandleW`. Define `SECURITY_WIN32` and include
`<windows.h>` and `<security.h>` for SSPI. Pass the borrowed `CredHandle*`
to `InitializeSecurityContextW` or `AcceptSecurityContext`. Delete the
resulting security contexts before destroying the binding. SSPI failures
retain their native status in `error_source::sspi`.

For an outbound client without a local identity, use `prepare_client()`
or `prepare_client(trust)`. No default certificate is selected. For an
identity, `prepare(context, role)` requires a named Microsoft Software KSP
key. It stages a fresh certificate with the provider reference, reopens
the key silently and checks the public key. Ephemeral keys return
`not_supported`; SSC never persists a key or switches providers. The
signing profile requires digital signature usage when Key Usage is present.
Crypt32 checks the local TLS role without requiring local trust. Microsoft
Application Policies take precedence over EKU; Any EKU permits either role.

[Schannel builds its outgoing chain outside the application](https://learn.microsoft.com/en-us/dotnet/core/extensions/sslstream-troubleshooting).
A private memory store cannot supply missing intermediates. Unlike .NET,
SSC never installs certificates into Windows CA stores. Preparation checks
the selected intermediates against a fresh offline system path in order,
excluding the terminal self-issued root. A missing or different intermediate
returns `not_supported`. Provision it separately before retrying. This is
a preflight, not a guarantee against subsequent changes to Windows stores.

**SSPI handshake completion alone does not authenticate a peer.** Like
[.NET on Windows](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStreamPal.Windows.cs),
clients use manual validation. Supply the target to SSPI, then call
`client.verify_peer(connection, expected_host)` on the completed `CtxtHandle`
from that binding. For mutual TLS request `ASC_REQ_MUTUAL_AUTH` and call
`server.verify_peer(connection)` without a host. Servers otherwise need not
request a client certificate. Require a successful **true** result before
application data; reject both errors and false verdicts, including a missing
required certificate. Repeat after renegotiation.

Verification reads `SECPKG_ATTR_REMOTE_CERT_CONTEXT`, treating peer-supplied
issuers as untrusted candidates. It uses the [offline Windows chain engine](validation.md)
with the opposite role's application policy and checks signing usage. Like
[Windows SslStream](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/Common/src/System/Net/Security/CertificateValidation.Windows.cs),
clients use `CERT_CHAIN_POLICY_SSL` on the same native chain after removing
trailing dots from the expected name. This differs from standalone
`matches_hostname`, notably for wildcard CNs and IP names with a DNS SAN.
A custom trust snapshot replaces system roots even when empty. Preparation
checks the [chain limits](validation.md) of 4,096 certificates and 64 MiB
of DER. Peer issuers share the remaining budget on each connection.
No revocation checks or downloads are requested.

## Peer verification

The [connection-scoped API](validation.md#connection-lifecycle) on both adapters
freezes the options before negotiation and requires [full authentication](validation.md#full-authentication-and-resumption).
Call `binding.begin_verification(options)`, then use only the returned
context for that connection. Retain both objects through teardown.

The [optional callback](validation.md#application-verification-options)
decides certificate policy after validation. Its decision cannot override
a failed handshake or provider failure. The raw bindings are unchanged.

**OpenSSL:** use the context instead of calling `SSL_new`. Attach
the transport BIOs to the context's borrowed `SSL*`; do not free, reset or
reconfigure the verification settings on that handle. Drive the handshake
and require `verify_remote_certificate()->accepted` after checking the
result for errors. A rejected handshake may still have diagnostics.
`SSL_get_verify_result` can retain a native error accepted by the callback.
If no client certificate was sent, `verify_remote_certificate()` invokes
the callback after negotiation, before application I/O.

**Schannel:** the [transport](../../tests/SchannelEndpoint.cppm) drives
`InitializeSecurityContextW` or `AcceptSecurityContext` with:

- `credential_handle()` for the private credential, not the raw binding.
- `native_handle()` as output `CtxtHandle` storage. Pass null for the prior
  context on the first call, then the same handle on subsequent calls.
- `request_flags()` plus transport buffer flags such as `ISC_REQ_ALLOCATE_MEMORY`
  or `ASC_REQ_ALLOCATE_MEMORY`. On the client pass a mutable copy of
  `target_name()` to SSPI. The server target is empty.

An anonymous client can receive `SEC_I_INCOMPLETE_CREDENTIALS` when
the server requests an optional certificate. Like
[Windows `SslStream`](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslStream.Protocol.cs),
continue `InitializeSecurityContextW` once with **empty input** on the
same context. Retain the anonymous credential; do not replay the server
flight, start a new connection or select a default certificate. This is
not handshake success. A server requiring a client certificate can reject
the empty response.

The context deletes the security context before freeing its credential.
Do not release either handle, start another negotiation on it or reuse a
decision after renegotiation. Forward the final output token. Require both
`SEC_E_OK` and a successful `verify_remote_certificate()` with `accepted`
before releasing application data. Schannel checks the session, chain,
name and optional callback **after** negotiation. The transport must
close a rejected connection even if the other end saw handshake success.
The [raw API](#schannel-windows) remains separate.

### Raw OpenSSL binding

Like .NET's [authentication options](https://github.com/dotnet/runtime/blob/v11.0.1/src/libraries/System.Net.Security/src/System/Net/Security/SslAuthenticationOptions.cs),
client bindings require a server certificate (`SSL_VERIFY_PEER`). The
transport supplies the expected peer name on the `SSL*`, not the reusable
credential. For DNS use `X509_VERIFY_PARAM_set1_host` on `SSL_get0_param`;
for IP literals use `X509_VERIFY_PARAM_set1_ip_asc`. Check the return code.
SNI is separate. Servers default to no client certificate request. To require
mutual TLS, call `SSL_set_verify` on the server connection with
`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` and a null callback.

Without explicit trust the binding uses SSC's bounded OpenSSL system sources.
A supplied trust snapshot replaces those sources, even when explicitly empty.
Only self-issued certificates enter the trusted store. Other certificates
from the same sources supplement the peer's untrusted chain during verification.
They can fill a missing issuer but cannot establish trust without an anchor,
even with `X509_V_FLAG_PARTIAL_CHAIN`. They do not change the chain reported
by `SSL_get_peer_cert_chain`.

The binding runs `X509_verify_cert` on the original certificates, including
the connection's name, signature, time and trust checks. It checks TLS purpose
separately on **every** element of the verified path, using the same rule as
for the local identity. As in .NET, `anyExtendedKeyUsage` (`2.5.29.37.0`)
allows either TLS role. If OpenSSL rejects that purpose, SSC rechecks it on a
temporary copy without the Any EKU extension so Key Usage, CA and legacy
certificate-type restrictions still apply. The copy is never transmitted or
used for path validation. No native chain failure is waived. The handshake
does not run SSC's separate offline CRL policy.

Local credential binding does not authorize a peer. The transport supplies
the expected identity independently. In an SSC verification integration,
capture the peer leaf and untrusted intermediates from the handshake, retain
or copy them before native callbacks return, and evaluate the configured
[chain and name policy](validation.md) before admitting application data.
Fail on missing required credentials, errors or a negative verdict. Do not
replace a native verification failure with a successful callback merely to
collect diagnostics. A transport that cannot enforce the requested checks
must reject the configuration.

## Interoperability

[Schannel](../../tests/TlsSchannel.Test.cpp) and [OpenSSL](../../tests/TlsOpenSSL.Test.cpp)
tests exercise native handshakes and a live connection after a failed rebind.
The opt-in [Windows TLS matrix](../../tests/dotnet/README.md#windows-tls-handshakes)
connects both adapters in either direction and compares the Windows side
with `SslStream`. The transport must forward the final SSPI token even when
negotiation has completed: it can contain a TLS 1.3 session ticket preceding
the first application record. The Schannel client processes that record
with `DecryptMessage` and passes the `SECBUFFER_EXTRA` data back to
`InitializeSecurityContextW` on `SEC_I_RENEGOTIATE`. This ticket handling
does not authorize a second authentication cycle.
