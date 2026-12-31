module;
#include <ssc/tls.hpp>

export module ssc.tls;
export import ssc.x509;

export namespace ssc::tls {
    using ::ssc::tls::role;
    using ::ssc::tls::certificate_trust;
    using ::ssc::tls::certificate_context;
    using ::ssc::tls::selection_policy;
    using ::ssc::tls::selection_error;
    using ::ssc::tls::selection_result;
    using ::ssc::tls::certificate_selector;
    using ::ssc::tls::certificate_inputs;
    using ::ssc::tls::refresh_status;
    using ::ssc::tls::credential_snapshot;
    using ::ssc::tls::certificate_provider;
}
