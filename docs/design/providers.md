# Selecting a cryptographic provider

[Design index](README.md) | [Interfaces](modules.md) | `import ssc.crypto;` or `#include <ssc/crypto.hpp>`

OpenSSL runs on **Linux and Windows**. CNG is **Windows only**. Applications
can select a provider at runtime when both are built. Selection belongs to an
immutable context, not a global setter: one Windows service can use CNG for a
machine identity and OpenSSL for a separate PEM-based client at the same time.

## Proposed API

```cpp
namespace ssc {
    enum class provider { openssl, cng };

    class provider_context {
    public:
        static bool available(provider choice) noexcept;
        static result<provider_context> create();
        static result<provider_context> create(provider choice);
        provider selected_provider() const noexcept;
    };
}
```

`available()` reports build and platform support, not permission to access a
key or support for every algorithm. `create()` selects the build default.
`create(choice)` requests exactly that provider. Both enum values are visible
on every platform so portable applications can parse the same configuration.
An unavailable choice returns `errc::not_supported`. Initialization failures
preserve the provider error. Neither case retries with another provider.

```cpp
#include <expected>
#include <filesystem>
import ssc.x509;

ssc::result<ssc::x509::certificate>
load_certificate(const std::filesystem::path& path, ssc::provider choice)
{
    auto ctx = ssc::provider_context::create(choice);
    if (!ctx) return std::unexpected(ctx.error());
    return ssc::x509::certificate_loader::load_file(*ctx, path);
}

// Explicitly use OpenSSL on either OS, even in a dual-provider Windows build.
auto cert = load_certificate("service.pem", ssc::provider::openssl);
```

Here `load_file` reads a public certificate only. To enumerate certificates
from the Windows machine's personal store, use the native context instead:

```cpp
ssc::result<ssc::x509::certificate_store> open_machine_store()
{
    auto ctx = ssc::provider_context::create(ssc::provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    return ssc::x509::certificate_store::open(
        *ctx, ssc::x509::store_name::my, ssc::x509::store_location::local_machine);
}
```

## Build and defaults

The CMake options `SSC_ENABLE_OPENSSL` and `SSC_ENABLE_CNG` control
which implementations are linked. They do not change the public API.
`SSC_ENABLE_CNG` requires Windows 10 or Windows Server 2016 or newer for
[CNG pseudo-handles](https://learn.microsoft.com/en-us/windows/win32/seccng/cng-algorithm-pseudo-handles)
and `BCryptHash`. There is no legacy algorithm-handle fallback.

| Platform | OpenSSL | CNG | Default for calls without a context |
| --- | --- | --- | --- |
| Linux | ON | OFF | OpenSSL |
| Windows, native build (default) | OFF | ON | CNG |
| Windows, OpenSSL only | ON | OFF | OpenSSL |
| Windows, dual provider | ON | ON | CNG |

Reject CNG on non-Windows targets and builds with neither provider at
configure time. Require [system OpenSSL 3](cmake.md) only when enabled.
Compile the same OpenSSL
implementation on Windows and Linux; keep filesystem and OS services separate
from the cryptographic implementation. The SSC `openssl` choice identifies
the backend, not a named OpenSSL 3 algorithm provider.

## Dispatch and ownership

- **Starting an operation:** factories and free functions that need a backend
  accept a `const ssc::provider_context&` as an optional leading overload,
  for example `crypto::hash(ctx, algorithm, data)`, `load_pkcs12(ctx, ...)`
  and `open_memory(ctx)`. Without a context or bound input, use the build
  default. Do not change ambient process or thread state.
- **Continuing an operation:** keys, certificates, stores, snapshots and
  incremental operations retain their provider state. Copies of a context
  share that state and can be used concurrently. Destroying the original
  context does not invalidate returned objects. Operations such as `key.sign`
  and `chain::build(leaf, policy)` use the bound provider, not the default.
- **Combining inputs:** an explicit context and all provider-bound operands
  must agree on the backend. Separate contexts selecting the same backend
  are compatible. Return `errc::provider_mismatch` before mutation or key
  use for mixed backends. To transfer public data, export DER or SPKI and
  reload explicitly. Never export private keys automatically.

## Capability boundaries

| Feature | OpenSSL on Linux or Windows | CNG on Windows |
| --- | --- | --- |
| Keys and cryptographic operations | OpenSSL EVP | BCrypt / NCrypt |
| Certificate primitives, path building and CMS | OpenSSL `libcrypto` | Windows certificate, chain and message APIs |
| Memory stores | Supported | Supported |
| Public PEM/DER directory stores | Read-only | Read-only |
| Windows named stores and native key associations | Not exposed by this backend | Windows certificate store APIs |
| [Chain trust](validation.md) | Default CA file and directories (plain and hashed PEM files), or explicit custom roots | Current-user system chain engine, or explicit custom roots |
| [Optional TLS bindings](native-interop.md) | OpenSSL `libssl` | Schannel |

`cng` names the Windows-native backend; CNG itself does not implement every
row. Windows OpenSSL does not automatically inherit Windows roots or access
non-exportable CNG keys. Use explicit custom roots for portable trust policy.
Unsupported capabilities return `not_supported`, never a backend switch.

SSC owns [bounded input parsing](parsing.md), hostname semantics and offline
evidence policy on both backends. See [provider parity](provider-parity.md)
for the division of work and required conformance cases.

**Acceptance:** Build each valid configuration and reject the invalid ones.
In a dual-provider Windows process, load the same DER concurrently through
both contexts, compare fingerprints, verify independent store lifetimes and
reject a cross-provider key association. On Linux, verify an explicit CNG
request fails without linking Windows libraries.
