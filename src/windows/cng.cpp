#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <algorithm>
#include <cstddef>
#include <expected>
#include <limits>
#include <memory>
#include <string_view>
#endif

#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>

#if NTDDI_VERSION < NTDDI_WINTHRESHOLD
#error SSC CNG requires a Windows 10 or Windows Server 2016 target or newer
#endif

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

namespace ssc::crypto::detail {

static std::unexpected<error> failure(std::string_view operation, NTSTATUS status)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::bcrypt,
        static_cast<ULONG>(status)});
}

// BCrypt's input buffer parameters predate const-correct signatures.
static PUCHAR input_pointer(byte_view input)
{
    return reinterpret_cast<PUCHAR>(const_cast<std::byte*>(input.data()));
}

struct algorithm_info {
    BCRYPT_ALG_HANDLE handle;
    ULONG size;
};

static result<algorithm_info> digest_type(hash_algorithm algorithm)
{
    switch (algorithm) {
    case hash_algorithm::sha256: return algorithm_info{BCRYPT_SHA256_ALG_HANDLE, 32};
    case hash_algorithm::sha384: return algorithm_info{BCRYPT_SHA384_ALG_HANDLE, 48};
    case hash_algorithm::sha512: return algorithm_info{BCRYPT_SHA512_ALG_HANDLE, 64};
    default: return std::unexpected(error{errc::invalid_hash_algorithm, "CNG hash algorithm"});
    }
}

struct cng_hash final : hash_state {
    BCRYPT_HASH_HANDLE handle = nullptr;
    ULONG digest_size = 0;

    ~cng_hash() override
    {
        if (handle) BCryptDestroyHash(handle);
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

    result<bytes> finish(bool) override
    {
        bytes output(digest_size);
        auto status = BCryptFinishHash(handle, reinterpret_cast<PUCHAR>(output.data()), digest_size, 0);
        if (!BCRYPT_SUCCESS(status)) return failure("BCryptFinishHash", status);
        return output;
    }
};

static result<state_ptr> create_hash(algorithm_info algorithm, byte_view key)
{
    if (key.size() > std::numeric_limits<ULONG>::max()) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "BCryptCreateHash"});
    }
    auto state = std::make_unique<cng_hash>();
    state->digest_size = algorithm.size;
    auto status = BCryptCreateHash(algorithm.handle, &state->handle, nullptr, 0,
        input_pointer(key), static_cast<ULONG>(key.size()), BCRYPT_HASH_REUSABLE_FLAG);
    if (!BCRYPT_SUCCESS(status)) return failure("BCryptCreateHash", status);
    return state;
}

result<state_ptr> make_cng_hash(hash_algorithm algorithm)
{
    auto info = digest_type(algorithm);
    if (!info) return std::unexpected(info.error());
    return create_hash(*info, {});
}

static result<bytes> one_shot(algorithm_info algorithm, byte_view key, byte_view input)
{
    if (input.size() > std::numeric_limits<ULONG>::max()) {
        auto state = create_hash(algorithm, key);
        if (!state) return std::unexpected(state.error());
        if (auto status = (*state)->update(input); !status) return std::unexpected(status.error());
        return (*state)->finish(false);
    }
    if (key.size() > std::numeric_limits<ULONG>::max()) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "BCryptHash"});
    }
    bytes output(algorithm.size);
    auto status = BCryptHash(algorithm.handle, input_pointer(key), static_cast<ULONG>(key.size()),
        input_pointer(input), static_cast<ULONG>(input.size()),
        reinterpret_cast<PUCHAR>(output.data()), algorithm.size);
    if (!BCRYPT_SUCCESS(status)) return failure("BCryptHash", status);
    return output;
}

result<bytes> cng_digest(hash_algorithm algorithm, byte_view input)
{
    auto info = digest_type(algorithm);
    if (!info) return std::unexpected(info.error());
    return one_shot(*info, {}, input);
}

result<bytes> cng_hmac(hash_algorithm algorithm, byte_view key, byte_view input)
{
    switch (algorithm) {
    case hash_algorithm::sha256: return one_shot({BCRYPT_HMAC_SHA256_ALG_HANDLE, 32}, key, input);
    case hash_algorithm::sha512: return one_shot({BCRYPT_HMAC_SHA512_ALG_HANDLE, 64}, key, input);
    default: return std::unexpected(error{errc::invalid_hash_algorithm, "CNG HMAC algorithm"});
    }
}

}
