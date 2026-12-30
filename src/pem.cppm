export module ssc.crypto.pem;
import std;
import ssc.crypto.backend;

namespace ssc::crypto::detail {

export inline constexpr std::string_view whitespace = " \t\r\n";
export inline constexpr std::size_t max_key_pem = 32 * 1024;

export std::string_view trim_pem(std::string_view text)
{
    auto start = text.find_first_not_of(whitespace);
    if (start == text.npos) return {};
    return text.substr(start, text.find_last_not_of(whitespace) - start + 1);
}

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
    std::size_t size)
{
    // OpenSSL before 3.5 can write the last group's padding bytes.
    if (output.size() < size + 2) {
        return std::unexpected(error{ssc::errc::invalid_argument, "Base64 size"});
    }
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return cng_decode_base64(text, output, size);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return openssl_decode_base64(text, output, size);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "Base64 decoder"});
    }
}

result<void> encode_lines(provider choice, byte_view der, std::span<char> output)
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return cng_encode_base64_lines(der, output);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return openssl_encode_base64_lines(der, output);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "encode_pem"});
    }
}

template<class Buffer>
result<Buffer> pem_buffer(provider choice, byte_view der, std::string_view label)
{
    const auto header = std::string("-----BEGIN ") + std::string(label) + "-----\n";
    const auto footer = std::string("-----END ") + std::string(label) + "-----";
    const auto encoded = (der.size() + 2) / 3 * 4;
    const auto body = encoded + (encoded + 63) / 64;
    Buffer result;
    result.resize(header.size() + body + footer.size());
    std::span<char> output;
    if constexpr (std::is_same_v<Buffer, secure_buffer>) {
        output = {reinterpret_cast<char*>(result.bytes().data()), result.bytes().size()};
    } else {
        output = result;
    }
    std::ranges::copy(header, output.begin());
    // Both encoders can write a NUL terminator where the footer will start.
    auto status = encode_lines(choice, der, output.subspan(header.size(), body + 1));
    if (!status) return std::unexpected(status.error());
    std::ranges::copy(footer, output.last(footer.size()).begin());
    return result;
}

export result<std::string> encode_pem(provider choice, byte_view der, std::string_view label)
{
    return pem_buffer<std::string>(choice, der, label);
}

export result<secure_buffer> encode_private_pem(provider choice, byte_view der, std::string_view label)
{
    return pem_buffer<secure_buffer>(choice, der, label);
}

}
