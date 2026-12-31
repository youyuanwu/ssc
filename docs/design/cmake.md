# Consuming SSC with CMake

[Design index](README.md) | [Modules and headers](modules.md) | [Provider options](providers.md)

SSC builds and installs `ssc.core`, `ssc.crypto`, `ssc.x509`, `ssc.cms` and `ssc.tls`. Both consumption paths
expose the same C++23 targets. Choose one source of SSC per build.

## From an installed package

For an application whose `main.cpp` uses `import ssc.crypto;`:

```cmake
cmake_minimum_required(VERSION 3.28)
project(cert_app LANGUAGES CXX)

find_package(ssc CONFIG REQUIRED COMPONENTS modules)
add_executable(cert_app main.cpp)
target_link_libraries(cert_app PRIVATE ssc::crypto_modules)
set_property(TARGET cert_app PROPERTY CXX_SCAN_FOR_MODULES ON)
```

Point `CMAKE_PREFIX_PATH` at the SSC installation prefix when configuring
the application, or set `ssc_DIR` to the directory containing `sscConfig.cmake`.
Use a [module-capable generator and compatible compiler profile](modules.md).

For `#include <ssc/crypto.hpp>`, use these lines after `project()` instead:

```cmake
find_package(ssc CONFIG REQUIRED)
add_executable(cert_app main.cpp)
target_link_libraries(cert_app PRIVATE ssc::crypto)
set_property(TARGET cert_app PROPERTY CXX_SCAN_FOR_MODULES OFF)
```

The header path still links a compiled library, but needs no module scanner.
The module target already links its underlying library. Neither path requires
manual include directories, crypto library flags or the SSC test framework.
Use `PUBLIC` instead of `PRIVATE` for a library exposing SSC types through
its public interface.

For certificates, replace `ssc::crypto_modules` with `ssc::x509_modules`
or `ssc::crypto` with `ssc::x509`. Both include their crypto dependencies.
For [TLS certificate contexts](tls.md), use `ssc::tls_modules` or `ssc::tls`.
These depend on X.509, not CMS or `libssl`.

## From a Git submodule

OpenSF can use the checkout under `third_party/ssc` instead of installing
SSC. Building SSC from source always requires modules, even when the parent
uses headers. Enable standard module discovery before the parent first
enables C++. For example:

```cmake
cmake_minimum_required(VERSION 3.30)
set(CMAKE_CXX_EXTENSIONS OFF)
include(third_party/ssc/cmake/ImportStd.cmake)
project(my_project LANGUAGES CXX)
```

After defining the consumer target:

```cmake
set(SSC_BUILD_TESTS OFF)
add_subdirectory(third_party/ssc EXCLUDE_FROM_ALL)

target_link_libraries(my_service PRIVATE ssc::crypto_modules)
set_property(TARGET my_service PROPERTY CXX_SCAN_FOR_MODULES ON)
```

Here `my_service` is an existing target. If it uses headers, link
`ssc::crypto` and leave scanning off for `my_service`.
Do not also call `find_package(ssc)` for an in-tree dependency.

The [SSC implementation](modules.md) uses `import std;`. Building SSC requires CMake
3.30+, Ninja and `23 IN_LIST CMAKE_CXX_COMPILER_IMPORT_STD`; configuration
fails rather than silently falling back. Standalone builds load the
[gate helper](../../cmake/ImportStd.cmake) automatically. For a toolchain
without module support, consume an ABI-compatible installed package via
headers instead of building SSC in the application.
Reconfigure with `--fresh` when changing the experimental gate or toolchain.

Set `SSC_ENABLE_OPENSSL` and `SSC_ENABLE_CNG` **before** adding the source
directory or building the package. They do not reconfigure an installed
package. The [provider context](providers.md) selects among built backends
at runtime.

## System OpenSSL only

SSC requires no vcpkg manifest or toolchain. When the OpenSSL backend is
enabled, use the system's installed OpenSSL development files (3 or newer). Never
download, vendor or build OpenSSL as part of SSC. A Windows CNG-only build
does not look for OpenSSL.

```cmake
if(SSC_ENABLE_OPENSSL)
    find_package(OpenSSL 3 MODULE REQUIRED COMPONENTS Crypto)
endif()
```

Link `OpenSSL::Crypto` for cryptographic operations. Only the OpenSSL TLS
binding requires `find_package(OpenSSL 3 MODULE REQUIRED COMPONENTS Crypto SSL)`
and `OpenSSL::SSL`. Use one installation for all headers and libraries.
Set `SSC_ENABLE_TLS_OPENSSL=ON` together with `SSC_ENABLE_OPENSSL=ON` to
build it. The binding is off by default outside the OpenSSL development
presets. Request `COMPONENTS tls_openssl` for `ssc::tls_openssl`, or
`COMPONENTS modules tls_openssl` for `ssc::tls_openssl_modules`. Without
that component the installed package requires only Crypto.

`SSC_ENABLE_TLS_SCHANNEL=ON` requires `SSC_ENABLE_CNG=ON` and is enabled
in both Windows CNG development presets. Request `COMPONENTS tls_schannel`
for `ssc::tls_schannel`, or `COMPONENTS modules tls_schannel` for
`ssc::tls_schannel_modules`. Only this adapter links `secur32`. It uses
`SCH_CREDENTIALS` (Windows 10 version 1809 / Server 2019 or newer) and
does not require OpenSSL.
When embedded, honor the parent's system dependency checks. CMake module
mode alone does not guarantee provenance: check the resolved include and
library paths against the platform's system installation and fail on a
missing, mixed or redirected copy. On Windows, `OPENSSL_ROOT_DIR` can point
to the system installation.

Propagate link requirements through targets. Use `find_dependency` in the
installed config for required imported targets, including static library
dependencies. Do not require `libssl` for an X.509-only consumer.

## Unit tests: bext-ut and CTest

Use `import boost.ut;` in all native SSC unit tests and CTest to run the
executables. Reuse a parent-provided `Boost::ut_module` or locate
[bext-ut](https://github.com/boost-ext/ut) through `Boost::ut`. Otherwise
fetch the pinned upstream release with CMake
[FetchContent](https://cmake.org/cmake/help/v3.28/module/FetchContent.html).
No separate Boost installation or package manager is required.

Keep `SSC_BUILD_TESTS` off by default, including when embedded in a parent
that enables its own tests. Dependency fetching and test registration
belong inside the test option:

```cmake
option(SSC_BUILD_TESTS "Build SSC unit tests" OFF)
if(SSC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
```

The [test build](../../tests/CMakeLists.txt) enables scanning and
`CXX_MODULE_STD` in the test directory and shares a single `boost.ut`
module among the executables. On Clang it compiles UT's `boost/ut.cppm`.
On MSVC, the [module interface](../../tests/ut-msvc.cppm) uses UT 2.3.1's
`BOOST_UT_CXX_MODULES` exports with the required UCRT declarations and
global attachment for inline variables. This avoids the unresolved `skip`
symbol without changing the fetched sources. No test case includes UT's
header directly.

Example registration after resolving the module target:

```cmake
add_executable(ssc_crypto_test Crypto.Test.cpp)
target_link_libraries(ssc_crypto_test PRIVATE ssc::crypto_modules ${ssc_ut})
add_test(NAME ssc.crypto COMMAND ssc_crypto_test)
```

Neither UT nor its module requirements are installed.
If a parent enables SSC tests, it must enable standard module discovery
before `project()` and enable testing at its top level.

The [Windows CI jobs](../../.github/workflows/build.yml) pin CMake and Ninja
and restore their PATH precedence after Visual Studio shell setup. CMake's
experimental `import std` gate is [version-specific](../../cmake/ImportStd.cmake).

Standalone test workflow with a compatible CMake 3.30+ and Ninja toolchain:

```powershell
cmake -S . -B build -G Ninja -DSSC_BUILD_TESTS=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure --no-tests=error
```

The first test configure needs Git and network access unless the parent
supplies a UT target or `FETCHCONTENT_SOURCE_DIR_UT` points to a local
checkout of the pinned release.

**Acceptance:** Configure installed and embedded consumers with tests off
and no network access. Check that no test framework is fetched or installed.
With tests enabled, exercise both the pinned fetch and local override.
Verify CTest discovers the cases and a failing assertion fails CTest.
Check that an enabled OpenSSL backend fails configuration without system
OpenSSL, while a CNG-only build succeeds without it.
Keep [.NET and OpenSF interoperability jobs](interop.md) separate.
