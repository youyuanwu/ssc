#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <string.h>
#include <sys/random.h>
#endif

#ifdef SSC_BUILD_MODULES
import std;
import ssc.core;
import ssc.core.random;
#else
#include <ssc/core.hpp>
#include "random.hpp"
#include <algorithm>
#include <cstring>
#include <string>
#include <utility>
#endif

namespace ssc {

std::error_code make_error_code(errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc"; }
        std::string message(int value) const override
        {
            switch (static_cast<errc>(value)) {
            case errc::invalid_argument: return "Invalid argument";
            case errc::invalid_state: return "Invalid operation for the current state";
            case errc::not_supported: return "Operation not supported";
            case errc::limit_exceeded: return "Resource limit exceeded";
            case errc::provider_failure: return "Cryptographic provider failed";
            case errc::random_failure: return "Random number generation failed";
            case errc::io_error: return "Input/output error";
            case errc::provider_mismatch: return "Cryptographic providers do not match";
            }
            return "Unknown SSC error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

void secure_erase(std::span<std::byte> buffer) noexcept
{
    if (buffer.empty()) return;
#ifdef _WIN32
    SecureZeroMemory(buffer.data(), buffer.size());
#else
    explicit_bzero(buffer.data(), buffer.size());
#endif
}

bool fixed_time_equals(byte_view left, byte_view right) noexcept
{
    if (left.size() != right.size()) return false;
    // Volatile reads keep the optimizer from skipping bytes after a mismatch.
    const volatile std::byte* a = left.data();
    const volatile std::byte* b = right.data();
    std::byte difference{};
    for (std::size_t i = 0; i < left.size(); ++i) {
        difference |= a[i] ^ b[i];
    }
    return difference == std::byte{};
}

secure_buffer::secure_buffer(std::size_t size) : storage_(size) {}

secure_buffer::~secure_buffer()
{
    secure_erase(storage_);
}

secure_buffer::secure_buffer(secure_buffer&& other) noexcept
{
    storage_.swap(other.storage_);
}

secure_buffer& secure_buffer::operator=(secure_buffer&& other) noexcept
{
    if (this != &other) {
        secure_buffer previous(std::move(*this));
        storage_.swap(other.storage_);
    }
    return *this;
}

void secure_buffer::resize(std::size_t size)
{
    if (size == storage_.size()) return;
    secure_buffer replacement(size);
    std::copy_n(storage_.begin(), std::min(size, storage_.size()), replacement.storage_.begin());
    storage_.swap(replacement.storage_);
}

secure_string::secure_string(std::string_view value) : storage_(value.size())
{
    if (!value.empty()) std::memcpy(storage_.bytes().data(), value.data(), value.size());
}

std::string_view secure_string::view() const noexcept
{
    auto value = storage_.bytes();
    if (value.empty()) return {};
    return {reinterpret_cast<const char*>(value.data()), value.size()};
}

result<void> random::fill(std::span<std::byte> output) noexcept
{
    return detail::fill_random(output, [](std::span<std::byte> buffer) -> result<std::size_t> {
        const auto count = std::min<std::size_t>(buffer.size(), 1024 * 1024);
#ifdef _WIN32
        auto status = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(buffer.data()),
            static_cast<ULONG>(count), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return std::unexpected(error{errc::random_failure, "BCryptGenRandom",
                error_source::bcrypt, static_cast<ULONG>(status)});
        }
        return count;
#else
        ssize_t n;
        do {
            n = getrandom(buffer.data(), count, 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            const auto native = static_cast<unsigned>(errno);
            return std::unexpected(error{errc::random_failure, "getrandom",
                error_source::posix, native});
        }
        return static_cast<std::size_t>(n);
#endif
    });
}

}
