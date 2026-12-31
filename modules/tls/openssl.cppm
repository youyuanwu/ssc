module;
#include <ssc/tls/openssl.hpp>

export module ssc.tls.openssl;
export import ssc.tls;

export namespace ssc::tls::openssl {
    using ::ssc::tls::openssl::binding;
    using ::ssc::tls::openssl::verification_context;
}
