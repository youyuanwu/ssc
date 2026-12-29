#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#endif

#include <openssl/err.h>
#include <openssl/x509.h>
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

result<native_certificate> load_openssl(byte_view der)
{
    auto cursor = reinterpret_cast<const unsigned char*>(der.data());
    auto end = cursor + der.size();
    auto cert = d2i_X509(nullptr, &cursor, static_cast<long>(der.size()));
    if (!cert) {
        return std::unexpected(error{errc::invalid_data, "d2i_X509", error_source::openssl,
            ERR_peek_last_error()});
    }
    native_certificate owner(cert, X509_free);
    if (cursor != end) return std::unexpected(error{errc::invalid_data, "d2i_X509"});
    return owner;
}

}
