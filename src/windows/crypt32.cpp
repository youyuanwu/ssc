#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#include <expected>
#include <memory>
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
import std;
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
