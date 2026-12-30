#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <cstddef>
#include <expected>
#include <memory>
#include <string_view>
#endif

#include <openssl/err.h>
#include <openssl/evp.h>

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

namespace ssc::crypto::detail {

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl,
        ERR_peek_last_error()});
}

struct evp_hash final : hash_state {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};

    result<void> update(byte_view input) override
    {
        if (EVP_DigestUpdate(ctx.get(), input.data(), input.size()) != 1) {
            return failure("EVP_DigestUpdate");
        }
        return {};
    }

    result<bytes> finish(bool reset) override
    {
        bytes output(EVP_MAX_MD_SIZE);
        unsigned int size = 0;
        if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(output.data()), &size) != 1) {
            return failure("EVP_DigestFinal_ex");
        }
        if (reset && EVP_DigestInit_ex2(ctx.get(), nullptr, nullptr) != 1) {
            return failure("EVP_DigestInit_ex2");
        }
        output.resize(size);
        return output;
    }
};

static const EVP_MD* digest_type(hash_algorithm algorithm)
{
    switch (algorithm) {
    case hash_algorithm::sha256: return EVP_sha256();
    case hash_algorithm::sha384: return EVP_sha384();
    case hash_algorithm::sha512: return EVP_sha512();
    default: return nullptr;
    }
}

result<state_ptr> make_openssl_hash(hash_algorithm algorithm)
{
    auto md = digest_type(algorithm);
    if (!md) return std::unexpected(error{errc::invalid_hash_algorithm, "hasher::create"});
    auto state = std::make_unique<evp_hash>();
    if (!state->ctx) return failure("EVP_MD_CTX_new");
    if (EVP_DigestInit_ex2(state->ctx.get(), md, nullptr) != 1) {
        return failure("EVP_DigestInit_ex2");
    }
    return state;
}

result<bytes> openssl_digest(hash_algorithm algorithm, byte_view input)
{
    auto md = digest_type(algorithm);
    if (!md) return std::unexpected(error{errc::invalid_hash_algorithm, "hash"});
    bytes output(EVP_MAX_MD_SIZE);
    std::size_t size = 0;
    if (EVP_Q_digest(nullptr, EVP_MD_get0_name(md), nullptr, input.data(), input.size(),
        reinterpret_cast<unsigned char*>(output.data()), &size) != 1) {
        return failure("EVP_Q_digest");
    }
    output.resize(size);
    return output;
}

result<bytes> openssl_hmac(hash_algorithm algorithm, byte_view key, byte_view input)
{
    auto md = digest_type(algorithm);
    if (!md) return std::unexpected(error{errc::invalid_hash_algorithm, "HMAC"});
    auto length = EVP_MD_get_size(md);
    if (length <= 0) return failure("EVP_MD_get_size");
    // A null key means reuse the previous key, not an empty key.
    const std::byte empty{};
    bytes output(static_cast<std::size_t>(length));
    std::size_t size = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, EVP_MD_get0_name(md), nullptr,
            key.empty() ? &empty : key.data(), key.size(),
            reinterpret_cast<const unsigned char*>(input.data()), input.size(),
            reinterpret_cast<unsigned char*>(output.data()), output.size(), &size)
        || size != output.size()) {
        return failure("EVP_Q_mac");
    }
    return output;
}

}
