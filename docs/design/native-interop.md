# Native TLS handoff

[Design index](README.md) | [Credential rotation](tls.md) | [Provider matrix](provider-parity.md)

**Planned.** The [offline certificate context](tls.md) is available now.
An application also needs a credential it can pass to its TLS stack.
Keep native types out of `ssc.tls`. Provide these **opt-in** adapters only
when TLS and the corresponding backend are enabled:

| Module / header | CMake library | Prepared object |
| --- | --- | --- |
| `ssc.tls.openssl` / `<ssc/tls/openssl.hpp>` | `ssc::tls_openssl` | `ssc::tls::openssl::binding` owns an `SSL_CTX` |
| `ssc.tls.schannel` / `<ssc/tls/schannel.hpp>` | `ssc::tls_schannel` | `ssc::tls::schannel::binding` owns an SSPI credential handle |

Both follow the [dual-interface convention](modules.md). Native consumers
include their SDK headers for the native names and functions they use.
Importing `ssc.tls` alone never imports either adapter.

## Preparation and lifetime

`binding::prepare(context, options)` selects the client or server role and
returns `ssc::result<binding>`. The move-only binding retains the
role-neutral `certificate_context`, provider
state and native resources. Reject a wrong backend (`provider_mismatch`),
wrong purpose, inaccessible key or unsupported option before publication.
There is no generic raw key getter and no export/reimport step.

`native_handle()` borrows from the binding. The caller must not free or
reconfigure it. Retain the binding for every connection using that generation.
For rotation, prepare a fresh binding before replacing the active one. Publish
the snapshot and binding together; destroy failed candidates without changing
the old generation. `on_change` observes success, not an opportunity to veto
publication. A native consumer registers preparation as part of refresh, not
as an `on_change` callback.

### OpenSSL (Linux and Windows)

Create a fresh context for the selected role and compatible OpenSSL library
context. Install the leaf, its actual key and ordered intermediates with
[`SSL_CTX_use_cert_and_key`](https://docs.openssl.org/3.4/man3/SSL_CTX_use_certificate/).
Check every return code and verify the key association before publication.
Never treat a null private key as proof of signing capability. The borrowed
`SSL_CTX*` is for `SSL_new`; free connections before the final binding.

The adapter publicly links `OpenSSL::SSL` and its matching `OpenSSL::Crypto`.
Require one compatible loaded OpenSSL instance across SSC and the consumer.
Do not exchange handles between independent static copies or different
runtimes. A version number alone cannot establish instance identity.

### Schannel (Windows native only)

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
