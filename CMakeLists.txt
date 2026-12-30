cmake_minimum_required(VERSION 3.28)
set(CMAKE_CXX_EXTENSIONS OFF)
option(SSC_BUILD_MODULES "Build SSC modules with import std and install public interfaces" ON)
option(SSC_BUILD_TESTS "Build SSC unit tests" OFF)
if((SSC_BUILD_MODULES OR SSC_BUILD_TESTS) AND NOT CMAKE_CXX_COMPILER_LOADED)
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

if((SSC_BUILD_MODULES OR SSC_BUILD_TESTS) AND
   (CMAKE_VERSION VERSION_LESS 3.30 OR NOT CMAKE_GENERATOR MATCHES "^Ninja" OR
    NOT 23 IN_LIST CMAKE_CXX_COMPILER_IMPORT_STD))
    message(FATAL_ERROR
        "SSC modules and bext-ut tests require CMake 3.30+, Ninja and C++23 import std support. "
        "Enable standard module discovery before the first project() call and configure a fresh build, "
        "or set SSC_BUILD_MODULES=OFF and SSC_BUILD_TESTS=OFF to build without modules.")
endif()

foreach(component IN ITEMS core crypto x509)
    add_library(ssc_${component} STATIC)
    add_library(ssc::${component} ALIAS ssc_${component})
    set_target_properties(ssc_${component} PROPERTIES EXPORT_NAME ${component})
    target_compile_features(ssc_${component} PUBLIC cxx_std_23)
    target_sources(ssc_${component} PUBLIC FILE_SET HEADERS
        BASE_DIRS include FILES include/ssc/${component}.hpp)
    if(SSC_BUILD_MODULES)
        set_target_properties(ssc_${component} PROPERTIES CXX_SCAN_FOR_MODULES ON CXX_MODULE_STD ON)
        target_compile_definitions(ssc_${component} PRIVATE SSC_BUILD_MODULES)
    endif()
endforeach()

target_sources(ssc_core PRIVATE src/core.cpp)
if(WIN32)
    target_link_libraries(ssc_core PRIVATE bcrypt)
endif()

target_sources(ssc_crypto PRIVATE src/crypto.cpp src/keys.cpp src/key_encoding.cpp)
target_link_libraries(ssc_crypto PUBLIC ssc::core)
target_sources(ssc_x509 PRIVATE src/x509.cpp src/der.cpp src/extensions.cpp src/issuance.cpp src/stores.cpp)
target_link_libraries(ssc_x509 PUBLIC ssc::crypto)
if(SSC_BUILD_MODULES)
    include(cmake/sscModules.cmake)
    ssc_add_modules("${CMAKE_CURRENT_SOURCE_DIR}/modules")
    target_sources(ssc_core PRIVATE FILE_SET CXX_MODULES
        BASE_DIRS src FILES src/random.cppm)
    target_sources(ssc_crypto PRIVATE FILE_SET CXX_MODULES
        BASE_DIRS src FILES src/backend.cppm)
    target_sources(ssc_x509 PRIVATE FILE_SET CXX_MODULES
        BASE_DIRS src FILES src/x509_backend.cppm src/der.cppm)
endif()
if(SSC_ENABLE_CNG)
    target_sources(ssc_crypto PRIVATE src/windows/cng.cpp src/windows/keys.cpp)
    target_sources(ssc_x509 PRIVATE src/windows/crypt32.cpp src/windows/issuance.cpp)
    set_property(TARGET ssc_crypto ssc_x509 APPEND PROPERTY COMPILE_DEFINITIONS SSC_ENABLE_CNG)
    target_link_libraries(ssc_crypto PRIVATE bcrypt crypt32 ncrypt)
    target_link_libraries(ssc_x509 PRIVATE crypt32)
endif()
if(SSC_ENABLE_OPENSSL)
    find_package(OpenSSL 3 MODULE REQUIRED COMPONENTS Crypto)
    include(cmake/CheckOpenSSL.cmake)
    target_sources(ssc_crypto PRIVATE src/openssl/evp.cpp src/openssl/keys.cpp)
    target_sources(ssc_x509 PRIVATE src/openssl/x509.cpp src/openssl/issuance.cpp)
    set_property(TARGET ssc_crypto ssc_x509 APPEND PROPERTY COMPILE_DEFINITIONS SSC_ENABLE_OPENSSL)
    target_link_libraries(ssc_crypto PRIVATE OpenSSL::Crypto)
    target_link_libraries(ssc_x509 PRIVATE OpenSSL::Crypto)
endif()

set(ssc_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/ssc")
install(TARGETS ssc_core ssc_crypto ssc_x509 EXPORT sscTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    FILE_SET HEADERS DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
install(EXPORT sscTargets NAMESPACE ssc:: DESTINATION "${ssc_package_dir}")
configure_package_config_file(cmake/sscConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/sscConfig.cmake"
    INSTALL_DESTINATION "${ssc_package_dir}")
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/sscConfig.cmake" cmake/CheckOpenSSL.cmake
    DESTINATION "${ssc_package_dir}")
install(FILES LICENSE DESTINATION "${CMAKE_INSTALL_DATADIR}/ssc")

if(SSC_BUILD_MODULES)
    install(FILES cmake/sscModules.cmake DESTINATION "${ssc_package_dir}")
    install(FILES modules/core.cppm modules/crypto.cppm modules/x509.cppm DESTINATION "${ssc_package_dir}/modules")
endif()

if(SSC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
