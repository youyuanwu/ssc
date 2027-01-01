set(CMAKE_CXX_SCAN_FOR_MODULES ON)
set(CMAKE_CXX_MODULE_STD ON)

if(TARGET Boost::ut_module)
    set(ssc_ut Boost::ut_module)
elseif(TARGET Boost::ut)
    get_target_property(ut_includes Boost::ut INTERFACE_INCLUDE_DIRECTORIES)
    list(TRANSFORM ut_includes REPLACE "^\\$<BUILD_INTERFACE:(.*)>$" "\\1")
    find_path(ut_include_dir boost/ut.cppm PATHS ${ut_includes} NO_DEFAULT_PATH NO_CACHE REQUIRED)
else()
    include(FetchContent)
    FetchContent_Declare(ut
        GIT_REPOSITORY https://github.com/boost-ext/ut.git
        GIT_TAG f923e6fe4b7542d75e0c4ee54ad0af6a5382a87c # v2.3.1
        SOURCE_SUBDIR include
    )
    FetchContent_MakeAvailable(ut)
    set(ut_include_dir "${ut_SOURCE_DIR}/include")
endif()

if(NOT TARGET Boost::ut_module)
    # Build one boost.ut interface for all test executables.
    add_library(ssc_ut_module STATIC)
    target_include_directories(ssc_ut_module PRIVATE "${ut_include_dir}")
    if(MSVC)
        target_sources(ssc_ut_module PUBLIC FILE_SET CXX_MODULES FILES ut-msvc.cppm)
    else()
        target_sources(ssc_ut_module PUBLIC FILE_SET CXX_MODULES
            BASE_DIRS "${ut_include_dir}" FILES "${ut_include_dir}/boost/ut.cppm")
    endif()
    set(ssc_ut ssc_ut_module)
endif()

add_executable(ssc_core_test Core.Test.cpp)
target_link_libraries(ssc_core_test PRIVATE ssc::core_modules ssc_core_internal ${ssc_ut})
add_test(NAME ssc.core COMMAND ssc_core_test)

add_executable(ssc_crypto_test Crypto.Test.cpp)
target_link_libraries(ssc_crypto_test PRIVATE ssc::crypto_modules ${ssc_ut})
target_compile_definitions(ssc_crypto_test PRIVATE
    TEST_CNG=$<BOOL:${SSC_ENABLE_CNG}> TEST_OPENSSL=$<BOOL:${SSC_ENABLE_OPENSSL}>)
add_test(NAME ssc.crypto COMMAND ssc_crypto_test)

add_library(ssc_test_identity OBJECT)
target_sources(ssc_test_identity PUBLIC FILE_SET CXX_MODULES FILES CertificateWithKey.cppm)
target_link_libraries(ssc_test_identity PUBLIC ssc::x509_modules)

add_executable(ssc_x509_test X509.Test.cpp)
target_link_libraries(ssc_x509_test PRIVATE ssc_test_identity ${ssc_ut})
if(SSC_ENABLE_OPENSSL AND OPENSSL_VERSION VERSION_LESS 4)
    target_compile_definitions(ssc_x509_test PRIVATE TEST_OPENSSL_3)
endif()
add_test(NAME ssc.x509 COMMAND ssc_x509_test WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")

add_executable(ssc_tls_test Tls.Test.cpp)
target_link_libraries(ssc_tls_test PRIVATE ssc::tls_modules ${ssc_ut})
add_test(NAME ssc.tls COMMAND ssc_tls_test)

if(SSC_ENABLE_OPENSSL)
    add_library(ssc_test_openssl_anchors OBJECT)
    target_sources(ssc_test_openssl_anchors PUBLIC FILE_SET CXX_MODULES FILES OpenSSLAnchors.cppm)
    target_link_libraries(ssc_test_openssl_anchors PUBLIC ssc::x509_modules OpenSSL::Crypto)
endif()

if(SSC_ENABLE_TLS_SCHANNEL OR SSC_ENABLE_TLS_OPENSSL)
    add_library(ssc_test_tls_policy OBJECT)
    target_sources(ssc_test_tls_policy PUBLIC FILE_SET CXX_MODULES FILES TlsPolicy.cppm)
    target_link_libraries(ssc_test_tls_policy PUBLIC ssc::tls_modules ${ssc_ut})
endif()

if(SSC_ENABLE_TLS_SCHANNEL)
    add_library(ssc_test_schannel OBJECT)
    target_sources(ssc_test_schannel PUBLIC FILE_SET CXX_MODULES FILES SchannelEndpoint.cppm)
    target_link_libraries(ssc_test_schannel PUBLIC ssc::tls_schannel_modules)
    add_executable(ssc_tls_schannel_test TlsSchannel.Test.cpp)
    target_link_libraries(ssc_tls_schannel_test PRIVATE ssc_test_schannel ssc_test_tls_policy crypt32)
    add_test(NAME ssc.tls.schannel COMMAND ssc_tls_schannel_test)
endif()

if(SSC_ENABLE_TLS_OPENSSL)
    add_executable(ssc_tls_openssl_test TlsOpenSSL.Test.cpp)
    target_link_libraries(ssc_tls_openssl_test PRIVATE ssc::tls_openssl_modules ssc_test_tls_policy ssc_test_openssl_anchors)
    add_test(NAME ssc.tls.openssl COMMAND ssc_tls_openssl_test)
endif()

add_executable(ssc_cms_test Cms.Test.cpp)
target_link_libraries(ssc_cms_test PRIVATE ssc::cms_modules ssc_test_identity ${ssc_ut})
if(SSC_ENABLE_OPENSSL)
    target_compile_definitions(ssc_cms_test PRIVATE TEST_OPENSSL)
    target_link_libraries(ssc_cms_test PRIVATE OpenSSL::Crypto)
endif()
add_test(NAME ssc.cms COMMAND ssc_cms_test WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")

if(SSC_ENABLE_CNG)
    add_executable(ssc_windows_store_test WindowsStore.Test.cpp)
    target_link_libraries(ssc_windows_store_test PRIVATE ssc_test_identity ssc_x509_internal ssc::cms_modules ${ssc_ut} crypt32)
    if(SSC_ENABLE_TLS_SCHANNEL)
        target_compile_definitions(ssc_windows_store_test PRIVATE TEST_SCHANNEL)
        target_link_libraries(ssc_windows_store_test PRIVATE ssc::tls_schannel_modules)
    endif()
    add_test(NAME ssc.windows_store COMMAND ssc_windows_store_test WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
endif()

add_executable(ssc_dotnet_probe EXCLUDE_FROM_ALL
    dotnet/main.cpp dotnet/Identity.cpp dotnet/Certificates.cpp dotnet/Stores.cpp dotnet/Chains.cpp
    dotnet/Hostnames.cpp dotnet/Crls.cpp dotnet/Discovery.cpp dotnet/Enveloped.cpp dotnet/Signatures.cpp dotnet/Signed.cpp dotnet/Pkcs12.cpp
    dotnet/Tls.cpp dotnet/WindowsKeys.cpp)
target_sources(ssc_dotnet_probe PRIVATE FILE_SET CXX_MODULES FILES dotnet/Probe.cppm)
target_link_libraries(ssc_dotnet_probe PRIVATE ssc::cms_modules ssc::tls_modules)
if(SSC_ENABLE_OPENSSL)
    target_compile_definitions(ssc_dotnet_probe PRIVATE TEST_OPENSSL)
    target_link_libraries(ssc_dotnet_probe PRIVATE ssc_test_openssl_anchors)
endif()
if(SSC_ENABLE_CNG)
    target_sources(ssc_dotnet_probe PRIVATE dotnet/WindowsIdentities.cpp)
    target_compile_definitions(ssc_dotnet_probe PRIVATE TEST_CNG)
    target_link_libraries(ssc_dotnet_probe PRIVATE ssc_x509_internal crypt32)
endif()
if(SSC_ENABLE_TLS_OPENSSL)
    target_sources(ssc_dotnet_probe PRIVATE dotnet/TlsHandshake.cpp)
    target_compile_definitions(ssc_dotnet_probe PRIVATE TEST_OPENSSL_TLS)
    target_link_libraries(ssc_dotnet_probe PRIVATE ssc::tls_openssl_modules)
endif()
if(SSC_ENABLE_TLS_SCHANNEL AND SSC_ENABLE_TLS_OPENSSL)
    target_compile_definitions(ssc_dotnet_probe PRIVATE TEST_WINDOWS_TLS)
    target_link_libraries(ssc_dotnet_probe PRIVATE ssc_test_schannel)
endif()

add_custom_target(ssc_dotnet_check
    COMMAND "${CMAKE_COMMAND}" -E env DOTNET_GENERATE_ASPNET_CERTIFICATE=false DOTNET_CLI_TELEMETRY_OPTOUT=1
        dotnet run --project dotnet/Check.csproj --artifacts-path "${CMAKE_CURRENT_BINARY_DIR}/dotnet" --
        "$<TARGET_FILE:ssc_dotnet_probe>" certificate.pem dotnet.pem authority.pem bmp-name.pem rsa.pem
        empty-subject.pem personal-name.pem
    DEPENDS ssc_dotnet_probe
    WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
    VERBATIM)

add_executable(ssc_mixed_test Mixed.Test.cpp consumer/header.cpp consumer/module.cpp)
target_link_libraries(ssc_mixed_test PRIVATE ssc::tls_modules ${ssc_ut})
add_test(NAME ssc.mixed COMMAND ssc_mixed_test WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
