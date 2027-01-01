cmake_minimum_required(VERSION 3.30)
set(CMAKE_CXX_EXTENSIONS OFF)
option(SSC_BUILD_TESTS "Build SSC unit tests" OFF)
if(NOT CMAKE_CXX_COMPILER_LOADED)
    include(cmake/ImportStd.cmake)
endif()
project(ssc LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "SSC currently supports Windows and Linux")
endif()

option(SSC_ENABLE_CNG "Enable Windows CNG" ${WIN32})
option(SSC_ENABLE_OPENSSL "Enable system OpenSSL" ${LINUX})
option(SSC_ENABLE_TLS_OPENSSL "Build the native OpenSSL TLS binding" OFF)
option(SSC_ENABLE_TLS_SCHANNEL "Build the native Windows Schannel TLS binding" OFF)

if(SSC_ENABLE_TLS_SCHANNEL AND NOT SSC_ENABLE_CNG)
    message(FATAL_ERROR "SSC_ENABLE_TLS_SCHANNEL requires SSC_ENABLE_CNG")
endif()
if(SSC_ENABLE_TLS_OPENSSL AND NOT SSC_ENABLE_OPENSSL)
    message(FATAL_ERROR "SSC_ENABLE_TLS_OPENSSL requires SSC_ENABLE_OPENSSL")
endif()
if(SSC_ENABLE_CNG AND NOT WIN32)
    message(FATAL_ERROR "SSC_ENABLE_CNG requires Windows")
endif()
if(SSC_ENABLE_CNG AND CMAKE_SYSTEM_VERSION VERSION_LESS 10.0)
    message(FATAL_ERROR "SSC_ENABLE_CNG requires Windows 10 or Windows Server 2016 or newer")
endif()
if(NOT SSC_ENABLE_CNG AND NOT SSC_ENABLE_OPENSSL)
    message(FATAL_ERROR "Enable SSC_ENABLE_OPENSSL or SSC_ENABLE_CNG")
endif()

set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
set(CMAKE_CXX_MODULE_STD OFF)
set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_GENERATOR MATCHES "^Ninja" OR NOT 23 IN_LIST CMAKE_CXX_COMPILER_IMPORT_STD)
    message(FATAL_ERROR
        "Building SSC requires Ninja and C++23 import std support. "
        "Enable standard module discovery before the first project() call and configure a fresh build. "
        "Header consumers can use an installed SSC package without module support.")
endif()

set(ssc_components core crypto x509 cms tls)
if(SSC_ENABLE_TLS_OPENSSL)
    list(APPEND ssc_components tls_openssl)
endif()
if(SSC_ENABLE_TLS_SCHANNEL)
    list(APPEND ssc_components tls_schannel)
endif()
foreach(component IN LISTS ssc_components)
    add_library(ssc_${component} STATIC)
    add_library(ssc::${component} ALIAS ssc_${component})
    set_target_properties(ssc_${component} PROPERTIES
        EXPORT_NAME ${component} CXX_SCAN_FOR_MODULES ON CXX_MODULE_STD ON)
    target_compile_features(ssc_${component} PUBLIC cxx_std_23)
    string(REPLACE "_" "/" path "${component}")
    target_sources(ssc_${component} PUBLIC FILE_SET HEADERS
        BASE_DIRS include FILES include/ssc/${path}.hpp)
endforeach()

target_sources(ssc_core PRIVATE src/core/core.cpp)

target_sources(ssc_crypto PRIVATE
    src/encoding/base64.cpp
    src/crypto/provider.cpp
    src/crypto/hash.cpp
    src/crypto/public_key.cpp
    src/crypto/private_key.cpp
    src/crypto/key_encoding.cpp
    src/crypto/pbes2.cpp
    src/crypto/encrypted_pkcs8.cpp)
target_link_libraries(ssc_crypto PUBLIC ssc::core)
target_sources(ssc_x509 PRIVATE
    src/x509/certificate.cpp
    src/x509/certificate_keys.cpp
    src/x509/certificate_loader.cpp
    src/x509/identity_loader.cpp
    src/x509/identity_file.cpp
    src/x509/certificate_request.cpp
    src/x509/chain.cpp
    src/x509/crl.cpp
    src/x509/crl_builder.cpp
    src/x509/der.cpp
    src/x509/distinguished_name.cpp
    src/x509/extensions.cpp
    src/x509/hostname.cpp
    src/x509/pem_bundle.cpp
    src/x509/pkcs7.cpp
    src/x509/pkcs12.cpp
    src/x509/pkcs12_decode.cpp
    src/x509/collection.cpp
    src/x509/search.cpp
    src/x509/store.cpp
    src/x509/directory_store.cpp)
target_link_libraries(ssc_x509 PUBLIC ssc::crypto)
target_sources(ssc_cms PRIVATE
    src/cms/enveloped.cpp src/cms/decode.cpp src/cms/recipients.cpp
    src/cms/signed.cpp src/cms/decode_signed.cpp
    PRIVATE FILE_SET CXX_MODULES BASE_DIRS src FILES src/cms/cms_der.cppm)
target_link_libraries(ssc_cms PUBLIC ssc::x509)
target_sources(ssc_tls PRIVATE src/tls/certificate_context.cpp)
target_link_libraries(ssc_tls PUBLIC ssc::x509)

include(cmake/sscModules.cmake)
ssc_add_modules("${CMAKE_CURRENT_SOURCE_DIR}/modules")

# Share internal BMIs across components and white-box tests, not with consumers.
foreach(component IN LISTS ssc_components)
    add_library(ssc_${component}_internal OBJECT)
    set_target_properties(ssc_${component}_internal PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_MODULE_STD ON)
    target_link_libraries(ssc_${component}_internal PUBLIC ssc_${component}_api)
    target_link_libraries(ssc_${component} PRIVATE "$<BUILD_LOCAL_INTERFACE:ssc_${component}_internal>")
endforeach()
target_sources(ssc_core_internal PUBLIC FILE_SET CXX_MODULES
    BASE_DIRS src FILES src/core/random.cppm)
if(WIN32)
    target_sources(ssc_core PRIVATE src/windows/windows_core.cpp)
    target_sources(ssc_x509 PRIVATE src/windows/windows_identity_file.cpp src/windows/windows_hostname.cpp)
    target_sources(ssc_core_internal PUBLIC FILE_SET CXX_MODULES FILES
        src/windows/windows_headers.cppm src/windows/windows_sdk.cppm)
    target_link_libraries(ssc_crypto_internal PUBLIC ssc_core_internal)
    target_link_libraries(ssc_core PRIVATE bcrypt)
    target_link_libraries(ssc_x509 PRIVATE advapi32 ws2_32)
else()
    target_sources(ssc_core PRIVATE src/linux/linux_core.cpp)
    target_sources(ssc_x509 PRIVATE src/linux/linux_identity_file.cpp src/linux/linux_hostname.cpp)
endif()
target_sources(ssc_crypto_internal PUBLIC FILE_SET CXX_MODULES
    BASE_DIRS src FILES
    src/encoding/der.cppm
    src/encoding/base64.cppm
    src/encoding/pem.cppm
    src/crypto/key_types.cppm
    src/crypto/key_formats.cppm)
target_sources(ssc_crypto PRIVATE FILE_SET CXX_MODULES
    BASE_DIRS src FILES src/crypto/hash.cppm)
target_sources(ssc_x509_internal PUBLIC FILE_SET CXX_MODULES
    BASE_DIRS src FILES src/x509/types.cppm src/x509/backend.cppm)
target_link_libraries(ssc_x509_internal PUBLIC ssc_crypto_internal)
target_sources(ssc_tls_internal PRIVATE src/tls/certificate_selector.cpp)
target_sources(ssc_tls_internal PUBLIC FILE_SET CXX_MODULES BASE_DIRS src FILES src/tls/validation.cppm)
target_link_libraries(ssc_tls_internal PRIVATE ssc_x509_internal)
target_sources(ssc_cms_internal PUBLIC FILE_SET CXX_MODULES
    BASE_DIRS src FILES src/cms/backend.cppm)
target_link_libraries(ssc_cms_internal PUBLIC ssc_x509_internal)
target_sources(ssc_x509 PRIVATE FILE_SET CXX_MODULES
    BASE_DIRS src FILES
    src/x509/der.cppm
    src/x509/file.cppm
    src/x509/input.cppm
    src/x509/pkcs12.cppm
    src/x509/name_match.cppm)

if(SSC_ENABLE_CNG)
    target_compile_definitions(ssc_core_internal PRIVATE SSC_ENABLE_CNG)
    if(SSC_ENABLE_TLS_SCHANNEL)
        target_compile_definitions(ssc_core_internal PRIVATE SSC_ENABLE_TLS_SCHANNEL)
        target_sources(ssc_tls_schannel_internal PRIVATE src/windows/windows_tls.cpp)
        target_link_libraries(ssc_tls_schannel_internal PRIVATE ssc_x509_internal ssc_tls_internal)
        target_link_libraries(ssc_tls_schannel PUBLIC ssc::tls secur32 PRIVATE crypt32)
    endif()
    target_sources(ssc_crypto_internal PUBLIC FILE_SET CXX_MODULES FILES src/windows/cng_keys.cppm)
    target_sources(ssc_crypto PRIVATE FILE_SET CXX_MODULES FILES src/windows/crypt32_base64.cppm)
    target_sources(ssc_crypto PRIVATE
        src/windows/cng_hash.cpp
        src/windows/bcrypt_keys.cpp
        src/windows/ncrypt_keys.cpp
        src/windows/ncrypt_storage.cpp
        src/windows/cng_key_encoding.cpp)
    target_sources(ssc_x509 PRIVATE
        src/windows/crypt32_certificate.cpp src/windows/crypt32_issuance.cpp src/windows/crypt32_pkcs12.cpp
        src/windows/crypt32_store.cpp src/windows/crypt32_chain.cpp src/windows/crypt32_crl.cpp
        PRIVATE FILE_SET CXX_MODULES FILES
        src/windows/crypt32_names.cppm src/windows/crypt32_certificate.cppm src/windows/crypt32_extensions.cppm)
    target_sources(ssc_cms PRIVATE src/windows/crypt32_cms.cpp src/windows/crypt32_signed.cpp)
    target_link_libraries(ssc_cms PRIVATE crypt32)
    set_property(TARGET ssc_crypto ssc_x509_internal ssc_cms APPEND PROPERTY COMPILE_DEFINITIONS SSC_ENABLE_CNG)
    target_link_libraries(ssc_crypto PRIVATE bcrypt crypt32 ncrypt)
    target_link_libraries(ssc_x509 PRIVATE crypt32 cryptnet ncrypt)
endif()
if(SSC_ENABLE_OPENSSL)
    if(SSC_ENABLE_TLS_OPENSSL)
        find_package(OpenSSL 3 MODULE REQUIRED COMPONENTS Crypto SSL)
        target_compile_definitions(ssc_crypto_internal PRIVATE SSC_ENABLE_TLS_OPENSSL)
        target_sources(ssc_tls_openssl_internal PRIVATE src/openssl/openssl_tls.cpp)
        target_link_libraries(ssc_tls_openssl_internal PRIVATE ssc_x509_internal ssc_tls_internal OpenSSL::SSL)
        target_link_libraries(ssc_tls_openssl PUBLIC ssc::tls OpenSSL::SSL)
    else()
        find_package(OpenSSL 3 MODULE REQUIRED COMPONENTS Crypto)
    endif()
    include(cmake/CheckOpenSSL.cmake)
    target_sources(ssc_crypto_internal PUBLIC FILE_SET CXX_MODULES FILES
        src/openssl/openssl_headers.cppm src/openssl/openssl_sdk.cppm src/openssl/openssl_keys.cppm)
    target_sources(ssc_crypto PRIVATE FILE_SET CXX_MODULES FILES src/openssl/openssl_base64.cppm)
    target_sources(ssc_crypto PRIVATE
        src/openssl/openssl_hash.cpp src/openssl/openssl_keys.cpp src/openssl/openssl_key_encoding.cpp)
    target_sources(ssc_x509 PRIVATE
        src/openssl/openssl_certificate.cpp src/openssl/openssl_issuance.cpp src/openssl/openssl_pkcs12.cpp
        src/openssl/openssl_store.cpp src/openssl/openssl_chain.cpp src/openssl/openssl_crl.cpp
        PRIVATE FILE_SET CXX_MODULES FILES src/openssl/openssl_names.cppm src/openssl/openssl_extensions.cppm
        src/openssl/openssl_trust.cppm)
    target_sources(ssc_cms PRIVATE src/openssl/openssl_cms.cpp)
    target_link_libraries(ssc_cms PRIVATE OpenSSL::Crypto)
    set_property(TARGET ssc_crypto ssc_x509_internal ssc_cms APPEND PROPERTY COMPILE_DEFINITIONS SSC_ENABLE_OPENSSL)
    target_link_libraries(ssc_crypto_internal PRIVATE OpenSSL::Crypto)
    target_link_libraries(ssc_crypto PRIVATE OpenSSL::Crypto)
    target_link_libraries(ssc_x509 PRIVATE OpenSSL::Crypto)
endif()

set(ssc_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/ssc")
install(TARGETS ssc_core ssc_crypto ssc_x509 ssc_cms ssc_tls EXPORT sscTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    FILE_SET HEADERS DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(EXPORT sscTargets NAMESPACE ssc:: DESTINATION "${ssc_package_dir}")
if(SSC_ENABLE_TLS_SCHANNEL)
    install(TARGETS ssc_tls_schannel EXPORT sscTlsSchannelTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        FILE_SET HEADERS DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
    install(EXPORT sscTlsSchannelTargets NAMESPACE ssc:: DESTINATION "${ssc_package_dir}")
    install(FILES modules/tls/schannel.cppm DESTINATION "${ssc_package_dir}/modules/tls")
endif()
if(SSC_ENABLE_TLS_OPENSSL)
    install(TARGETS ssc_tls_openssl EXPORT sscTlsOpenSSLTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
        FILE_SET HEADERS DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
    install(EXPORT sscTlsOpenSSLTargets NAMESPACE ssc:: DESTINATION "${ssc_package_dir}")
    install(FILES modules/tls/openssl.cppm DESTINATION "${ssc_package_dir}/modules/tls")
endif()
configure_package_config_file(cmake/sscConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/sscConfig.cmake"
    INSTALL_DESTINATION "${ssc_package_dir}")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/sscConfig.cmake" cmake/CheckOpenSSL.cmake
    DESTINATION "${ssc_package_dir}")
install(FILES LICENSE DESTINATION "${CMAKE_INSTALL_DATADIR}/ssc")

install(FILES cmake/sscModules.cmake DESTINATION "${ssc_package_dir}")
install(FILES modules/core.cppm modules/crypto.cppm modules/x509.cppm modules/cms.cppm modules/tls.cppm
    DESTINATION "${ssc_package_dir}/modules")

if(SSC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
