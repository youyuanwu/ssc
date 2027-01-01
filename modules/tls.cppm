module;
#include <ssc/tls.hpp>

export module ssc.tls;
export import ssc.x509;

export namespace ssc::tls {
    using ::ssc::tls::role;
    using ::ssc::tls::ssl_policy_errors;
    using ::ssc::tls::operator|;
    using ::ssc::tls::operator&;
    using ::ssc::tls::validation_stage_status;
    using ::ssc::tls::peer_validation_stages;
    using ::ssc::tls::peer_validation_result;
    using ::ssc::tls::peer_validation_context;
    using ::ssc::tls::remote_certificate_validation_callback;
    using ::ssc::tls::ssl_client_authentication_options;
    using ::ssc::tls::ssl_server_authentication_options;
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
