#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#ifndef SSC_USE_IMPORT_STD
#include <expected>
#include <memory>
#endif

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
#ifdef SSC_USE_IMPORT_STD
import std;
#endif
#endif

namespace ssc::x509::detail {

result<native_certificate> load_crypt32(byte_view der)
{
    auto cert = CertCreateCertificateContext(X509_ASN_ENCODING,
        reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()));
    if (!cert) {
        return std::unexpected(error{errc::invalid_data, "CertCreateCertificateContext",
            error_source::crypt32, GetLastError()});
    }
    return native_certificate(cert, CertFreeCertificateContext);
}

}
