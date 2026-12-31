#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <vector>

namespace ssc {

enum class errc {
    invalid_argument = 1,
    invalid_state = 2,
    not_supported = 3,
    limit_exceeded = 4,
    provider_failure = 5,
    random_failure = 6,
    io_error = 7,
    provider_mismatch = 8
};

[[nodiscard]] std::error_code make_error_code(errc code) noexcept;

enum class error_source { ssc, openssl, bcrypt, posix, crypt32, win32, ncrypt, sspi };

struct error {
    std::error_code code;
    std::string_view operation;
    error_source source = error_source::ssc;
    std::uint64_t native_code = 0;
};

template<class T>
using result = std::expected<T, error>;
using bytes = std::vector<std::byte>;
using byte_view = std::span<const std::byte>;

void secure_erase(std::span<std::byte> buffer) noexcept;
[[nodiscard]] bool fixed_time_equals(byte_view left, byte_view right) noexcept;

class secure_buffer {
public:
    explicit secure_buffer(std::size_t size = 0);
    ~secure_buffer();
    secure_buffer(secure_buffer&&) noexcept;
    secure_buffer& operator=(secure_buffer&&) noexcept;
    secure_buffer(const secure_buffer&) = delete;
    secure_buffer& operator=(const secure_buffer&) = delete;

    [[nodiscard]] std::span<std::byte> bytes() noexcept { return storage_; }
    [[nodiscard]] byte_view bytes() const noexcept { return storage_; }
    void resize(std::size_t size);

private:
    ssc::bytes storage_;
};

class secure_string {
public:
    explicit secure_string(std::string_view value);
    [[nodiscard]] std::string_view view() const noexcept;

private:
    secure_buffer storage_;
};

namespace random {
    [[nodiscard]] result<void> fill(std::span<std::byte> output) noexcept;
}

}

template<> struct std::is_error_code_enum<ssc::errc> : std::true_type {};
