#include <ssc/crypto.hpp>
#include <utility>

ssc::result<ssc::crypto::digest> module_digest(ssc::crypto::hasher stream);

bool mixed_round_trip()
{
    auto stream = ssc::crypto::hasher::create(ssc::crypto::hash_algorithm::sha256);
    if (!stream) return false;
    auto result = module_digest(std::move(*stream));
    auto expected = ssc::crypto::hash(ssc::crypto::hash_algorithm::sha256, {});
    return result && expected && *result == *expected;
}
