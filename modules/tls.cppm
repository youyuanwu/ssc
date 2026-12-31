module;
#include <ssc/tls.hpp>

export module ssc.tls;
export import ssc.x509;

export namespace ssc::tls {
    using ::ssc::tls::role;
    using ::ssc::tls::certificate_trust;
    using ::ssc::tls::certificate_context;
}
