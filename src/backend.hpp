#pragma once

#ifndef SSC_BUILD_MODULES
#include "hash_state.hpp"
#endif

namespace ssc::crypto::detail {

result<state_ptr> make_openssl_hash(hash_algorithm algorithm);
result<bytes> openssl_digest(hash_algorithm algorithm, byte_view input);
result<bytes> openssl_hmac_sha256(byte_view key, byte_view input);
result<state_ptr> make_cng_hash(hash_algorithm algorithm);
result<bytes> cng_digest(hash_algorithm algorithm, byte_view input);
result<bytes> cng_hmac_sha256(byte_view key, byte_view input);

}
