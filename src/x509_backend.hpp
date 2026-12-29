#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/core.hpp>
#include <memory>
#endif

namespace ssc::x509::detail {

using native_certificate = std::shared_ptr<const void>;
result<native_certificate> load_openssl(byte_view der);
result<native_certificate> load_crypt32(byte_view der);

}
