export module ssc.encoding.base64;
import std;
import ssc.crypto;

namespace ssc::encoding {

export inline constexpr std::string_view whitespace = " \t\r\n";

export std::optional<std::size_t> decoded_size(std::string_view body)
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

export result<void> decode_base64(provider choice, std::string_view text, std::span<std::byte> output,
    std::size_t size);
export result<void> encode_lines(provider choice, byte_view der, std::span<char> output);

}
