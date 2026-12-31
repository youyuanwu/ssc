# Native TLS handoff

[Design index](README.md) | [Credential rotation](tls.md) | [Provider matrix](provider-parity.md)

The [offline certificate context](tls.md) prepares a role-neutral local
identity. The optional OpenSSL binding is available on Linux and Windows.
Schannel is planned. Native types stay out of `ssc.tls`.

| Module / header | CMake library | Prepared object |
| --- | --- | --- |
| `ssc.tls.openssl` / `<ssc/tls/openssl.hpp>` | `ssc::tls_openssl` | `ssc::tls::openssl::binding` owns an `SSL_CTX` |
| Planned: `ssc.tls.schannel` / `<ssc/tls/schannel.hpp>` | `ssc::tls_schannel` | `ssc::tls::schannel::binding` owns an SSPI credential handle |

Both follow the [dual-interface convention](modules.md). Native consumers
include their SDK headers for the native names and functions they use.
Importing `ssc.tls` alone never imports either adapter.

## Preparation and lifetime

`binding::prepare(context, role::client)` or `binding::prepare(context, role::server)`
selects the local role and
returns `ssc::result<binding>`. The move-only binding retains the
role-neutral `certificate_context`, provider
state and native resources. Reject a wrong backend (`provider_mismatch`),
wrong purpose, inaccessible key or unsupported option before publication.
There is no private key export/reimport step. Hand native handles only to
trusted code: a consumer with access to an `SSL_CTX` can also access its
OpenSSL key. SSC's key export policy controls SSC APIs, not external SDK calls.

`native_handle()` borrows from the binding. The caller must not free or
reconfigure it. Retain the binding for every connection using that generation.
For rotation, prepare a fresh binding before replacing the active one. Publish
the snapshot and binding together; destroy failed candidates without changing
the old generation. `on_change` observes success, not an opportunity to veto
publication. A native consumer registers preparation as part of refresh, not
as an `on_change` callback.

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

### Schannel (planned, Windows native only)

Retain a certificate context with a usable key association and the required
intermediate store. Acquire the inbound or outbound credential with
`AcquireCredentialsHandle`. Expose a borrowed `CredHandle*` for SSPI; release
it with `FreeCredentialsHandle` after the security contexts are gone.
Do not install intermediates as roots or select a default certificate.

An ephemeral CNG key is not universally usable by Schannel.
[`PKCS12_NO_PERSIST_KEY`](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-pfximportcertstore)
associates a process-local key context that cannot be marshaled to LSASS.
If the selected path requires a persisted key, reject an ephemeral identity
with `not_supported` and identify the persistence requirement. Only the
caller may explicitly provision a persisted key. Never silently persist or
switch to OpenSSL.

## Peer verification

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

**Acceptance:** Exercise client and server loopback handshakes on each
backend. Verify the peer sees the intended leaf and intermediates, a bad
name fails, and a failed rebind preserves the live connection. Test a
non-exportable key and the unsupported Schannel ephemeral path; assert no
unexpected key persistence. Releasing the original store must not invalidate
a live binding.
