module;
#include <ssc/x509.hpp>

export module ssc.x509;
export import ssc.crypto;

export namespace ssc::x509 {
    using ::ssc::x509::certificate_errc;
    using ::ssc::x509::store_errc;
    using ::ssc::x509::make_error_code;
    using ::ssc::x509::certificate_limits;
    using ::ssc::x509::certificate_collection_limits;
    using ::ssc::x509::pkcs12_loader_limits;
    using ::ssc::x509::name_attribute;
    using ::ssc::x509::relative_distinguished_name;
    using ::ssc::x509::name_type;
    using ::ssc::x509::distinguished_name;
    using ::ssc::x509::extension;
    using ::ssc::x509::typed_extension;
    using ::ssc::x509::basic_constraints;
    using ::ssc::x509::key_usage_flags;
    using ::ssc::x509::operator|;
    using ::ssc::x509::operator&;
    using ::ssc::x509::key_usage;
    using ::ssc::x509::enhanced_key_usage;
    using ::ssc::x509::subject_alternative_name;
    using ::ssc::x509::subject_key_identifier;
    using ::ssc::x509::authority_key_identifier;
    using ::ssc::x509::extension_collection;
    using ::ssc::x509::certificate;
    using ::ssc::x509::request_extension;
    using ::ssc::x509::certificate_request;
    using ::ssc::x509::certificate_loader;
    using ::ssc::x509::revocation_reason;
    using ::ssc::x509::revoked_certificate;
    using ::ssc::x509::crl_limits;
    using ::ssc::x509::certificate_revocation_list;
    using ::ssc::x509::by_fingerprint;
    using ::ssc::x509::by_subject;
    using ::ssc::x509::by_issuer;
    using ::ssc::x509::by_common_name;
    using ::ssc::x509::by_dns_san;
    using ::ssc::x509::by_serial_number;
    using ::ssc::x509::valid_at;
    using ::ssc::x509::certificate_collection;
    using ::ssc::x509::chain_trust_mode;
    using ::ssc::x509::chain_policy;
    using ::ssc::x509::chain_status_flags;
    using ::ssc::x509::chain_element;
    using ::ssc::x509::chain_result;
    using ::ssc::x509::chain;
    using ::ssc::x509::store_name;
    using ::ssc::x509::store_location;
    using ::ssc::x509::open_mode;
    using ::ssc::x509::directory_store_limits;
    using ::ssc::x509::certificate_store;
}
