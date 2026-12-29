# SSC

A standalone C++23 library with matching named modules and traditional
headers. Available components:

| Module | Header | Functionality |
| --- | --- | --- |
| `ssc.core` | `<ssc/core.hpp>` | Results and errors, move-only secret storage, erasure, fixed-time comparison and OS random bytes |
| `ssc.crypto` | `<ssc/crypto.hpp>` | Provider selection, one-shot and incremental SHA-256/384/512, HMAC-SHA-256 |
| `ssc.x509` | `<ssc/x509.hpp>` | Single public DER/PEM certificates, structured names, validity, serials, SHA-2 fingerprints, raw and typed extensions |

Certificate stores, private keys, chain validation, CMS and TLS are
[planned](docs/design/README.md), not implemented yet.

## Inspect a certificate

Link `ssc::x509_modules` for the module or `ssc::x509` for the header.

```cpp
#include <filesystem>
import ssc.x509;

int main()
{
    auto cert = ssc::x509::certificate_loader::load_file("server.pem");
    if (!cert) return 1;
    auto fingerprint = cert->fingerprint(ssc::crypto::hash_algorithm::sha256);
    if (!fingerprint) return 2;
    auto san = cert->extensions().get<ssc::x509::subject_alternative_name>();
    if (!san) return 3;  // Malformed or duplicate extension.
    if (!*san) return 4; // Absent extension.
    return (*san)->dns_names.empty() ? 5 : 0;
}
```

Loading does not check trust, verify signatures, install a certificate or
import a key. See [certificate limits and ownership](docs/design/x509.md).

## Windows development

Use an x64 Visual Studio developer shell with MSVC, CMake 3.28+ and Ninja
1.11+. `windows-dev` enables CNG and system OpenSSL (3 or newer). Use
`windows-cng` for a build without OpenSSL or `windows-openssl` for OpenSSL
only. Ensure the OpenSSL runtime DLL is visible to the loader.

```powershell
cmake --preset windows-dev
cmake --build build\windows-dev --parallel 2
ctest --test-dir build\windows-dev --output-on-failure --no-tests=error
cmake --install build\windows-dev --prefix "$PWD\build\install"
```

On Linux use the `linux-dev` preset with Clang, matching `clang-scan-deps`,
libc++ and the system OpenSSL development package. The test configuration
uses Clang/libc++ 20 with CMake 3.31 or newer. Replace the build directory
above with `build/linux-dev`.

Presets enable the bext-ut tests. All unit tests use `import boost.ut;` and
require a Ninja toolchain with C++23 `import std;` support (CMake 3.30+),
even if the library itself uses headers. Only test builds fetch the pinned
dependency when neither `Boost::ut_module` nor `Boost::ut` is supplied.
For offline builds point `FETCHCONTENT_SOURCE_DIR_UT` at a local checkout.
Without a preset, tests are off by default.

## Building the provider implementation

With `SSC_BUILD_MODULES=ON` (default), the OpenSSL and CNG sources are
implementation units of private `ssc.crypto.backend` and `ssc.x509.backend`
modules. The Windows X.509 backend uses Crypt32. On Ninja
builds, SSC enables `import std;` when CMake reports C++23 standard library
module support. To require it on MSVC, configure a fresh build:

```powershell
cmake --fresh --preset windows-dev -DSSC_USE_IMPORT_STD=ON
```

CMake 3.30 through 4.4 gate this feature before compiler discovery. When
using `add_subdirectory`, the parent must enable the gate before its first
C++ `project()` call. `SSC_USE_IMPORT_STD=OFF` keeps the module implementation
units but uses standard headers. `SSC_BUILD_MODULES=OFF` builds ordinary
translation units instead. Neither installed consumption path below needs
`import std;` or the private backend interface.

## Consume the installed package

Pass `-DCMAKE_PREFIX_PATH=<install-prefix>` to CMake. For a module consumer:

```cmake
find_package(ssc CONFIG REQUIRED COMPONENTS modules)
target_link_libraries(app PRIVATE ssc::crypto_modules)
set_property(TARGET app PROPERTY CXX_SCAN_FOR_MODULES ON)
```

```cpp
#include <span>
#include <string_view>
import ssc.crypto;

int main()
{
    auto ctx = ssc::provider_context::create();
    if (!ctx) return 1;
    auto data = std::as_bytes(std::span(std::string_view{"abc"}));
    auto digest = ssc::crypto::hash(*ctx, ssc::crypto::hash_algorithm::sha256, data);
    return digest ? 0 : 2;
}
```

For headers, use `find_package(ssc CONFIG REQUIRED)`, link `ssc::crypto`
and replace the import with `#include <ssc/crypto.hpp>`. The same targets
are available through `add_subdirectory`. Set `SSC_BUILD_MODULES=OFF` to
omit module interfaces entirely. See [consumer tests](tests/consumer).

`provider_context::create()` prefers CNG when built, otherwise OpenSSL.
Pass `ssc::provider::openssl` or `ssc::provider::cng` to request a specific
backend. Unsupported selections return `ssc::errc::not_supported`; native
algorithm resources are acquired when starting an operation. No fallback
occurs. `hasher::finish()` consumes the stream.
