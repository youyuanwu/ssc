# Consuming SSC with CMake

[Design index](README.md) | [Modules and headers](modules.md) | [Provider options](providers.md)

**Proposed build contract.** SSC does not yet ship a CMake project or an
installed package. Both consumption paths below will expose the same C++23
targets. Choose one source of SSC per build.

## From an installed package

For an application whose `main.cpp` uses `import ssc.x509;`:

```cmake
cmake_minimum_required(VERSION 3.28)
project(cert_app LANGUAGES CXX)

find_package(ssc CONFIG REQUIRED COMPONENTS modules)
add_executable(cert_app main.cpp)
target_link_libraries(cert_app PRIVATE ssc::x509_modules)
set_property(TARGET cert_app PROPERTY CXX_SCAN_FOR_MODULES ON)
```

Point `CMAKE_PREFIX_PATH` at the SSC installation prefix when configuring
the application, or set `ssc_DIR` to the directory containing `sscConfig.cmake`.
Use a [module-capable generator and compatible compiler profile](modules.md).

For `#include <ssc/x509.hpp>`, use these lines after `project()` instead:

```cmake
find_package(ssc CONFIG REQUIRED)
add_executable(cert_app main.cpp)
target_link_libraries(cert_app PRIVATE ssc::x509)
```

The header path still links a compiled library, but needs no module scanner.
The module target already links its underlying library. Neither path requires
manual include directories, crypto library flags or the SSC test framework.
Use `PUBLIC` instead of `PRIVATE` for a library exposing SSC types through
its public interface.

## From a Git submodule

OpenSF can use the checkout under `third_party/ssc` instead of installing
SSC. From the parent project, before linking any consumers:

```cmake
set(SSC_BUILD_MODULES ON)
set(SSC_BUILD_TESTS OFF)
add_subdirectory(third_party/ssc EXCLUDE_FROM_ALL)

target_link_libraries(my_service PRIVATE ssc::x509_modules)
set_property(TARGET my_service PROPERTY CXX_SCAN_FOR_MODULES ON)
```

Here `my_service` is an existing target. For headers only, set
`SSC_BUILD_MODULES` to `OFF`, link `ssc::x509` and omit the scanning line.
Do not also call `find_package(ssc)` for an in-tree dependency.

Set `SSC_ENABLE_OPENSSL` and `SSC_ENABLE_CNG` **before** adding the source
directory or building the package. They do not reconfigure an installed
package. The [provider context](providers.md) selects among built backends
at runtime.

## System OpenSSL only

SSC requires no vcpkg manifest or toolchain. When the OpenSSL backend is
enabled, use the system's installed OpenSSL 3 development files. Never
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
When embedded, honor the parent's system dependency checks. CMake module
mode alone does not guarantee provenance: check the resolved include and
library paths against the platform's system installation and fail on a
missing, mixed or redirected copy. On Windows, `OPENSSL_ROOT_DIR` can point
to the system installation.

Propagate link requirements through targets. Use `find_dependency` in the
installed config for required imported targets, including static library
dependencies. Do not require `libssl` for an X.509-only consumer.

## Unit tests: bext-ut and CTest

Use [bext-ut](https://github.com/boost-ext/ut) for all native SSC unit tests
and CTest to run the executables. Reuse a parent-provided `Boost::ut` target
or fetch the pinned upstream release with CMake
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

Example `tests/CMakeLists.txt` for a test using `<boost/ut.hpp>` and the SSC
X.509 header:

```cmake
if(NOT TARGET Boost::ut)
    include(FetchContent)
    FetchContent_Declare(ut
        GIT_REPOSITORY https://github.com/boost-ext/ut.git
        GIT_TAG f923e6fe4b7542d75e0c4ee54ad0af6a5382a87c # v2.3.1
        EXCLUDE_FROM_ALL
    )
    FetchContent_MakeAvailable(ut)
endif()

add_executable(ssc_x509_test X509.Test.cpp)
target_link_libraries(ssc_x509_test PRIVATE ssc::x509 Boost::ut)
add_test(NAME ssc.x509 COMMAND ssc_x509_test)
```

Use `<boost/ut.hpp>` for the portable test runner even when testing SSC
imports. This does not require building the test framework's own module.
When `SSC_BUILD_MODULES` is enabled, also exercise `ssc::x509_modules` in
an importing test target with scanning enabled. Do not import and include
the same SSC component in one translation unit. Keep `Boost::ut` private to test
executables and out of the install/export graph. If a parent explicitly
enables SSC tests, it must enable testing at its own top level for discovery.

Proposed standalone test workflow using CMake 3.28+ and Ninja from the SSC root:

```powershell
cmake -S . -B build -G Ninja -DSSC_BUILD_TESTS=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure --no-tests=error
```

The first test configure needs Git and network access unless the parent
supplies `Boost::ut` or `FETCHCONTENT_SOURCE_DIR_UT` points to a local
checkout of the pinned release.

**Acceptance:** Configure installed and embedded consumers with tests off
and no network access. Check that no test framework is fetched or installed.
With tests enabled, exercise both the pinned fetch and local override.
Verify CTest discovers the cases and a failing assertion fails CTest.
Check that an enabled OpenSSL backend fails configuration without system
OpenSSL, while a CNG-only build succeeds without it.
Keep [.NET and OpenSF interoperability jobs](interop.md) separate.
