#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/crypto.hpp>
#include <optional>
#endif

namespace ssc::crypto::detail {

inline constexpr std::string_view whitespace = " \t\r\n";
inline constexpr std::size_t max_key_pem = 32 * 1024;

inline std::string_view trim_pem(std::string_view text)
{
    auto start = text.find_first_not_of(whitespace);
    if (start == text.npos) return {};
    return text.substr(start, text.find_last_not_of(whitespace) - start + 1);
}

inline std::optional<std::size_t> decoded_size(std::string_view body)
{
    constexpr std::string_view alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::size_t count = 0;
    unsigned padding = 0;
    std::size_t last = 0;
    for (char c : body) {
        if (whitespace.contains(c)) continue;
        ++count;
        if (c == '=') {
            if (++padding > 2) return std::nullopt;
        } else {
            last = alphabet.find(c);
            if (padding || last == alphabet.npos) return std::nullopt;
        }
    }
    // Native Base64 decoders may ignore nonzero unused bits in the last digit.
    if (count % 4 || (last & ((1u << (padding * 2)) - 1))) return std::nullopt;
    return count / 4 * 3 - padding;
}

result<void> decode_base64(provider choice, std::string_view text, std::span<std::byte> output, std::size_t size);

}
