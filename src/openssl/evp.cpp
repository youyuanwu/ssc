#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#ifndef SSC_USE_IMPORT_STD
#include <cstddef>
#include <expected>
#include <memory>
#include <string_view>
#endif

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
#ifdef SSC_USE_IMPORT_STD
import std;
#endif
#endif

namespace ssc::crypto::detail {

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::openssl,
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

    result<bytes> finish() override
    {
        bytes output(EVP_MAX_MD_SIZE);
        unsigned int size = 0;
        if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(output.data()), &size) != 1) {
            return failure("EVP_DigestFinal_ex");
        }
        output.resize(size);
        return output;
    }
};

result<state_ptr> make_openssl_hash(hash_algorithm algorithm)
{
    const EVP_MD* md;
    switch (algorithm) {
    case hash_algorithm::sha256: md = EVP_sha256(); break;
    case hash_algorithm::sha384: md = EVP_sha384(); break;
    case hash_algorithm::sha512: md = EVP_sha512(); break;
    default: return std::unexpected(error{errc::invalid_argument, "hasher::create"});
    }

    auto state = std::make_unique<evp_hash>();
    if (!state->ctx) return failure("EVP_MD_CTX_new");
    if (EVP_DigestInit_ex2(state->ctx.get(), md, nullptr) != 1) {
        return failure("EVP_DigestInit_ex2");
    }
    return state;
}

result<bytes> openssl_hmac_sha256(byte_view key, byte_view input)
{
    // A null key means reuse the previous key, not an empty key.
    const std::byte empty{};
    bytes output(32);
    std::size_t size = 0;
    if (!EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr,
            key.empty() ? &empty : key.data(), key.size(),
            reinterpret_cast<const unsigned char*>(input.data()), input.size(),
            reinterpret_cast<unsigned char*>(output.data()), output.size(), &size)
        || size != output.size()) {
        return failure("EVP_Q_mac");
    }
    return output;
}

}
