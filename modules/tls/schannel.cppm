module;
#include <ssc/tls/schannel.hpp>

export module ssc.tls.schannel;
export import ssc.tls;

export namespace ssc::tls::schannel {
    using ::ssc::tls::schannel::verification_context;
    using ::ssc::tls::schannel::binding;
}
