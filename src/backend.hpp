#pragma once

#ifndef SSC_BUILD_MODULES
#include "hash_state.hpp"
#include "private_key.hpp"
#endif

namespace ssc::crypto::detail {

result<state_ptr> make_openssl_hash(hash_algorithm algorithm);
result<bytes> openssl_digest(hash_algorithm algorithm, byte_view input);
result<bytes> openssl_hmac_sha256(byte_view key, byte_view input);
result<state_ptr> make_cng_hash(hash_algorithm algorithm);
result<bytes> cng_digest(hash_algorithm algorithm, byte_view input);
result<bytes> cng_hmac_sha256(byte_view key, byte_view input);

result<key_ptr> generate_openssl_key(provider_context ctx, signature_scheme scheme, unsigned bits);
result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits);
result<bool> openssl_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);
result<bool> cng_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);
result<std::string> openssl_encode_pem(byte_view der, const char* label);
result<std::string> cng_encode_pem(byte_view der, const char* label);

}
