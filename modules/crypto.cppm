module;
#include <ssc/crypto.hpp>

export module ssc.crypto;
export import ssc.core;

export namespace ssc {
    using ::ssc::provider;
    using ::ssc::provider_context;

    namespace crypto {
        using ::ssc::crypto::errc;
        using ::ssc::crypto::key_errc;
        using ::ssc::crypto::make_error_code;
        using ::ssc::crypto::hash_algorithm;
        using ::ssc::crypto::digest;
        using ::ssc::crypto::public_key;
        using ::ssc::crypto::private_key;
        using ::ssc::crypto::private_key_format;
        using ::ssc::crypto::key_export_policy;
        using ::ssc::crypto::key_storage_location;
        using ::ssc::crypto::ec_curve;
        using ::ssc::crypto::signature_scheme;
        using ::ssc::crypto::to_hex;
        using ::ssc::crypto::hasher;
        using ::ssc::crypto::hash;
        using ::ssc::crypto::hmac_sha256;
        using ::ssc::crypto::hmac_sha512;
    }
}
