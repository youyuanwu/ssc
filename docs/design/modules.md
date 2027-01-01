# C++ modules and headers

[Design index](README.md) | C++23 | Distribution and build design

Use named C++ modules for new SSC examples, applications and integration
tests. Ship ordinary headers for every public API too. These are two ways
to consume **one library**, not two builds of its implementation. Choosing
`import` or `#include` does not change [provider selection](providers.md),
type identity, object ownership or error handling.

## Consumer example

An importing translation unit includes the standard facilities it names.
Consumers do not require `import std;`, header units or a precompiled header.

```cpp
#include <filesystem>
import ssc.x509;

ssc::result<ssc::x509::certificate> read_cert(const std::filesystem::path& path)
{
    return ssc::x509::certificate_loader::load_file(path);
}
```

For the header version, replace `import ssc.x509;` with
`#include <ssc/x509.hpp>`. The function and its callers stay the same.
Use one access style per SSC dependency chain in a translation unit. Different
translation units in the same program may use different styles and exchange
SSC objects directly. Including headers does **not** make SSC header-only.

## Public module graph

| Interface source | Declares | Re-exports | Module consumer target |
| --- | --- | --- | --- |
| `modules/core.cppm` | `ssc.core` | None | `ssc::core_modules` |
| `modules/crypto.cppm` | `ssc.crypto` | `ssc.core` | `ssc::crypto_modules` |
| `modules/x509.cppm` | `ssc.x509` | `ssc.crypto` | `ssc::x509_modules` |
| `modules/cms.cppm` | `ssc.cms` | `ssc.x509` | `ssc::cms_modules` |
| `modules/tls.cppm` | `ssc.tls` | `ssc.x509` | `ssc::tls_modules` |
| `modules/tls/openssl.cppm` | `ssc.tls.openssl` | `ssc.tls` | `ssc::tls_openssl_modules` |
| `modules/tls/schannel.cppm` | `ssc.tls.schannel` | `ssc.tls` | `ssc::tls_schannel_modules` |

Use `export import` for these public dependencies. The corresponding
component header includes the same dependencies. For example, importing
`ssc.x509` makes `ssc::result`, `ssc::provider_context` and certificate
types visible, without exposing CMS, TLS or provider implementation headers.
Both `ssc.cms` and `ssc.tls` reuse the same `ssc.x509` module.
The last two rows are [optional native bindings](native-interop.md), never
re-exported by a portable interface. Enable only the bindings supported by
the selected build. Native SDK usage requirements stop at those targets.

## One declaration and one definition

Keep declarations, templates and public inline definitions in self-contained
headers under `include/ssc/`. In each interface unit include its header in
the **global module fragment**, then export the public names explicitly.
For example, this excerpt shows part of `modules/x509.cppm`:

```cpp
module;
#include <ssc/x509.hpp>

export module ssc.x509;
export import ssc.crypto;

export namespace ssc::x509 {
    using ::ssc::x509::certificate;
    using ::ssc::x509::certificate_loader;
    using ::ssc::x509::certificate_store;
    using ::ssc::x509::certificate_collection;
}
```

The `using` declarations expose the original entities. Do not redeclare
classes inside a named module, include the header after `export module`, or
maintain separate class definitions for the two interfaces. Export all public
overloads, aliases, operators and templates, not implementation details.
The [core](core.md) module also exports names in `ssc` itself, not a new
`ssc::core` namespace.

Define public non-inline functions once in ordinary component `.cpp` files.
They import their own public module. Do not attach these definitions to a
named module: they implement global-module declarations shared with header
consumers. Provider build
flags must not change exported class layout or inline behavior.

## Private implementation units

Keep SSC headers in `include/ssc/` for the public API. Internal declarations
live directly in named module interfaces under `src/`; import them rather
than textually including private headers. The public interfaces never
re-export internal modules.

| Build target | Internal module | Purpose |
| --- | --- | --- |
| `ssc_core_internal` | [`ssc.core.random`](../../src/core/random.cppm) | Random-fill loop shared with the failure-injection test |
| `ssc_core_internal` | [`ssc.native.windows`](../../src/windows/windows_sdk.cppm) | Windows RNG, erasure and file publication; additional BCrypt, NCrypt and Crypt32 declarations when CNG is enabled |
| `ssc_crypto_internal` | [`ssc.native.openssl`](../../src/openssl/openssl_sdk.cppm) | OpenSSL declarations, constants and typed macro wrappers when OpenSSL is enabled |
| `ssc_crypto_internal` | [`ssc.encoding.der`](../../src/encoding/der.cppm) | Bounded DER reader shared by key and certificate decoding |
| `ssc_crypto_internal` | [`ssc.encoding.base64`](../../src/encoding/base64.cppm) | Base64 validation and provider dispatch |
| `ssc_crypto_internal` | [`ssc.encoding.pem`](../../src/encoding/pem.cppm) | PEM framing for public and secure buffers |
| `ssc_crypto_internal` | [`ssc.crypto.keys`](../../src/crypto/key_types.cppm) | Key ownership and signature profiles |
| `ssc_crypto_internal` | [`ssc.crypto.key_formats`](../../src/crypto/key_formats.cppm) | Key input limits and shared [PBES2 inspection and decryption](../../src/crypto/pbes2.cpp) for PKCS#8 and PKCS#12 |
| `ssc_crypto_internal` | [`ssc.crypto.windows`](../../src/windows/cng_keys.cppm), [`ssc.crypto.openssl`](../../src/openssl/openssl_keys.cppm) | Enabled key providers and native certificate signing bridges |
| `ssc_crypto` | [`ssc.crypto.hash`](../../src/crypto/hash.cppm) | Hash state, digest and HMAC contracts |
| `ssc_x509_internal` | [`ssc.x509.backend`](../../src/x509/backend.cppm) | Provider dispatch and shared [contracts](../../src/x509/types.cppm) |
| `ssc_tls_internal` | [`ssc.tls.validation`](../../src/tls/validation.cppm) | Shared TLS stage reporting, certificate absence and final callback decision |
| `ssc_x509` | [`ssc.x509.der`](../../src/x509/der.cppm) | Certificate-specific structural checks |
| `ssc_x509` | [`ssc.x509.pkcs12`](../../src/x509/pkcs12.cppm) | Staged PFX processing, native integrity checks and export |
| `ssc_x509` | [`ssc.x509.input`](../../src/x509/input.cppm), [`ssc.x509.file`](../../src/x509/file.cppm) | Certificate PEM decoding, input limits, bounded reads and private file publication |
| `ssc_x509` | [`ssc.x509.name_match`](../../src/x509/name_match.cppm) | ASCII comparison for directory extensions and name filters, DNS validation and IPv6 parsing |
| `ssc_cms_internal` | [`ssc.cms.backend`](../../src/cms/backend.cppm) | EnvelopedData and SignedData admission, identity selection and native provider contracts |
| `ssc_cms` | [`ssc.cms.der`](../../src/cms/cms_der.cppm) | Shared ContentInfo framing, issuer/serial, SHA-256 and MGF1 checks |

Dotted names are independent modules. Use a partition (`:name`) for code
shared only within its owning module:

- The [Base64 dispatcher](../../src/encoding/base64.cpp) imports only the
  enabled `:windows` and `:openssl` implementation partitions. Neither
  native codec needs the private key or certificate implementation.
- `ssc.x509.backend` re-exports its `:types` interface partition. Its
  provider units import `:windows_names`, `:windows_extensions`,
  `:openssl_names`, `:openssl_extensions` or [the system trust reader](../../src/openssl/openssl_trust.cppm) as needed. The Windows store and
  certificate loader also share `:windows_certificate` for context ownership.
  None of these implementation partitions is re-exported.

Keep public API definitions in focused ordinary translation units. For
example, [single certificates](../../src/x509/certificate_loader.cpp),
[identities](../../src/x509/identity_loader.cpp), [PEM bundles](../../src/x509/pem_bundle.cpp)
and [PKCS#7](../../src/x509/pkcs7.cpp) share input checks without sharing
object-selection policy. [Search](../../src/x509/search.cpp) keeps the
selection template with its callers, separate from collection mutation
and directory enumeration.

The `*_internal` object libraries provide `PUBLIC FILE_SET CXX_MODULES`
only to build-tree targets that need to import them. Their owning components
archive the objects via private `BUILD_LOCAL_INTERFACE` links. X.509 can
import crypto internals without archiving those objects again. Modules used
by just one component stay in that component's `PRIVATE` file set. The
shared [test fixture module](../../tests/CertificateWithKey.cppm) belongs
only to the test build.

[CMake](../../CMakeLists.txt) selects one set of OS implementations per build:
[Windows](../../src/windows/windows_core.cpp) or [Linux](../../src/linux/linux_core.cpp)
for randomness and secure erasure, and the corresponding
[Windows](../../src/windows/windows_identity_file.cpp) or
[Linux](../../src/linux/linux_identity_file.cpp) implementation of `ssc.x509.file`.
For hostname matching, `inet_pton` comes from
[Winsock](../../src/windows/windows_hostname.cpp) or
[libc](../../src/linux/linux_hostname.cpp); neither performs DNS resolution.
The [shared writer](../../src/x509/identity_file.cpp) handles encoding and
staging names. OS selection is independent of `SSC_ENABLE_CNG` and
`SSC_ENABLE_OPENSSL`: an OpenSSL-only Windows build still uses Win32 file APIs.

Provider units import the private SDK modules and use the original SDK names.
Only their [Windows](../../src/windows/windows_headers.cppm) and
[OpenSSL](../../src/openssl/openssl_headers.cppm) `:headers` partitions include
the native headers. Re-export declarations with `using`. For function-like
macros, parenthesize the wrapper name in the declaration to suppress expansion,
but call the macro normally in the body. Capture object-like macro values in
the partition's non-exported `values` namespace. The primary interface can
then declare typed constants with the original names because imports do not
bring macros into scope. Keep library logic such as TLS handshake policy
and alert interpretation in the provider implementation, not the SDK modules.

Keep Windows structure-layout switches such as
`CMSG_ENVELOPED_ENCODE_INFO_HAS_CMS_FIELDS` in the headers partition.
Independent native interoperability tests still include the SDK headers
directly and must use compatible structure layouts.

The DER and provider `.cpp` files are named module implementation units.
Use `extern "C++"` when
completing types forward-declared in public headers, such as the hash
state and key implementations. Other internal declarations and their
definitions belong to the named module. Prefix provider file names with
`openssl_`, `windows_`, `linux_`, `cng_`, `bcrypt_`, `ncrypt_` or `crypt32_` to keep object
basenames distinct within each archive, including for MSVC incremental linking.

All four implementation targets enable `CXX_MODULE_STD` and import `std`.
Neither the private interfaces nor the CMake standard-library target are
public package dependencies.

## Building and installing

See [CMake consumption and tests](cmake.md) for installed and embedded
examples. Both expose the same targets, with no test dependencies exported.

Building SSC from source requires CMake 3.30+, Ninja and C++23 `import std;`
support, for example Clang with libc++ on Linux or MSVC on Windows.
Consuming installed public modules only needs CMake 3.28+ with a
[module-capable compiler and generator](https://cmake.org/cmake/help/latest/manual/cmake-cxxmodules.7.html).
Installed header consumers need a compatible C++23 ABI but no module support.

**Module consumer** (after defining `app`):

```cmake
find_package(ssc CONFIG REQUIRED COMPONENTS modules)
target_link_libraries(app PRIVATE ssc::x509_modules)
set_property(TARGET app PROPERTY CXX_SCAN_FOR_MODULES ON)
```

**Header consumer** (no module generation or scanner required):

```cmake
find_package(ssc CONFIG REQUIRED)
target_link_libraries(app PRIVATE ssc::x509)
set_property(TARGET app PROPERTY CXX_SCAN_FOR_MODULES OFF)
```

In the source tree, [the module helper](../../cmake/sscModules.cmake) builds
each public interface once as an object library before its implementation.
The implementation archives those objects through a build-local dependency.
The `ssc::<component>_modules` targets expose the interface and compiled
component together without creating a circular build dependency.

The installed package has two layers:

1. Install the compiled component libraries, their `HEADERS` file sets and
   ordinary exported targets. Propagate `cxx_std_23`, include directories and
   link requirements. Do not export private `CXX_MODULES` file sets.
2. Install the `.cppm` sources and a package
   helper. Requesting `COMPONENTS modules` creates local module targets for
   one compatible build profile, with `ssc::<component>_modules` aliases. Register each interface
   as a `PUBLIC FILE_SET CXX_MODULES` on a real library target. Link that
   target publicly to its component library and the module targets it
   re-exports. Keep the same consumer-facing aliases as the in-tree build.
   Build only the module targets required by the consumer.

This compiles the interface units with the consumer's toolchain rather than
shipping compiler-specific binary module interfaces (BMIs) or requiring
Visual Studio to build BMIs from imported targets. Use a compatible compiler
ABI, standard library, runtime and configuration for the underlying compiled
library. Do not share BMIs across incompatible builds. A required `modules`
component must fail clearly if not installed; never silently replace imports
with includes. Consuming the library through headers must not activate the
helper or set global scanning flags.

### One compatible profile per build tree

Compiling an interface locally does not make its BMI compatible with
arbitrary per-target options. [Clang's consistency rules](https://clang.llvm.org/docs/StandardCPlusPlusModules.html#consistency-requirements)
reject different language modes even when both support modules. A minimum
`cxx_std_23` feature alone does not enforce matching modes.

Use one profile per configuration shared by module targets and importers:
compiler and target, C++ dialect and extensions, standard library and ABI,
runtime and iterator-debug mode, exception/RTTI settings, `wchar_t` width
and definitions affecting public declarations. Propagate the agreed settings
as target usage requirements. Record the compiled library's ABI requirements
separately; rebuilding a BMI cannot repair an incompatible binary.

Check known incompatible target properties at configuration/generation and
reject them with the target and mismatched setting. For compiler-specific
flags, retain compiler consistency diagnostics and treat module mismatch
warnings as errors. Do not claim CMake can infer every flag from a consuming
target. Use a separate build tree for an incompatible profile, or a header
consumer if the underlying library ABI still matches. Never silently mix
incompatible BMIs or change unrelated targets' compiler flags.

## Acceptance

- Install into a clean prefix and build independent header and module
  consumers of each component. Compile the same API examples both ways,
  including templates, overloads, typed filters and error propagation.
- Link a mixed executable: construct a provider context and certificate via
  headers, pass them to a module consumer for lookup, and destroy the result
  across the boundary. Repeat in reverse. Check that both see the same
  provider and fingerprint, with no duplicate definitions or state.
- Import `ssc.cms` and `ssc.tls` together and check that `ssc.x509` is built
  once per compatible configuration. Build an X.509-only consumer without TLS.
- Build two importers with the same profile, then deliberately request
  different dialects or conflicting ABI definitions. Require a diagnostic
  before the incompatible binary is linked. Repeat with a compatible header
  consumer to ensure module rules do not leak into that path.
- Compile an import-only consumer using namespace operators and any public
  standard-library specializations (hashing, formatting or ranges). Verify
  reachability rather than assuming `using` exports specializations.
- Check a plain `find_package(ssc CONFIG REQUIRED)` consumer with scanning off
  and no module targets created.
  Run the module tests on both OSes, including both Windows providers.
