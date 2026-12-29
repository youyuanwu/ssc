#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#endif

#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#ifndef SSC_USE_IMPORT_STD
#include <algorithm>
#include <cstddef>
#include <expected>
#include <limits>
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

static std::unexpected<error> failure(std::string_view operation, NTSTATUS status)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::bcrypt,
        static_cast<ULONG>(status)});
}

// BCrypt's input buffer parameters predate const-correct signatures.
static PUCHAR input_pointer(byte_view input)
{
    return reinterpret_cast<PUCHAR>(const_cast<std::byte*>(input.data()));
}

struct cng_hash final : hash_state {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE handle = nullptr;
    ULONG digest_size = 0;

    ~cng_hash() override
    {
        if (handle) BCryptDestroyHash(handle);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }

    result<void> update(byte_view input) override
    {
        while (!input.empty()) {
            auto chunk = input.first(std::min<std::size_t>(input.size(), std::numeric_limits<ULONG>::max()));
            auto status = BCryptHashData(handle, input_pointer(chunk), static_cast<ULONG>(chunk.size()), 0);
            if (!BCRYPT_SUCCESS(status)) return failure("BCryptHashData", status);
            input = input.subspan(chunk.size());
        }
        return {};
    }

    result<bytes> finish() override
    {
        bytes output(digest_size);
        auto status = BCryptFinishHash(handle, reinterpret_cast<PUCHAR>(output.data()), digest_size, 0);
        if (!BCRYPT_SUCCESS(status)) return failure("BCryptFinishHash", status);
        return output;
    }
};

static result<state_ptr> create_hash(hash_algorithm algorithm, ULONG flags, byte_view key)
{
    if (key.size() > std::numeric_limits<ULONG>::max()) {
        return std::unexpected(error{errc::limit_exceeded, "BCryptCreateHash"});
    }
    auto state = std::make_unique<cng_hash>();
    LPCWSTR name;
    switch (algorithm) {
    case hash_algorithm::sha256: name = BCRYPT_SHA256_ALGORITHM; state->digest_size = 32; break;
    case hash_algorithm::sha384: name = BCRYPT_SHA384_ALGORITHM; state->digest_size = 48; break;
    case hash_algorithm::sha512: name = BCRYPT_SHA512_ALGORITHM; state->digest_size = 64; break;
    default: return std::unexpected(error{errc::invalid_argument, "hasher::create"});
    }
    auto status = BCryptOpenAlgorithmProvider(&state->algorithm, name, nullptr, flags);
    if (!BCRYPT_SUCCESS(status)) return failure("BCryptOpenAlgorithmProvider", status);
    status = BCryptCreateHash(state->algorithm, &state->handle, nullptr, 0,
        input_pointer(key), static_cast<ULONG>(key.size()), 0);
    if (!BCRYPT_SUCCESS(status)) return failure("BCryptCreateHash", status);
    return state;
}

result<state_ptr> make_cng_hash(hash_algorithm algorithm)
{
    return create_hash(algorithm, 0, {});
}

result<bytes> cng_hmac_sha256(byte_view key, byte_view input)
{
    auto state = create_hash(hash_algorithm::sha256, BCRYPT_ALG_HANDLE_HMAC_FLAG, key);
    if (!state) return std::unexpected(state.error());
    if (auto status = (*state)->update(input); !status) return std::unexpected(status.error());
    return (*state)->finish();
}

}
