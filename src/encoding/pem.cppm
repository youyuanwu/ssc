export module ssc.encoding.pem;
import std;
import ssc.crypto;
import ssc.encoding.base64;

namespace ssc::encoding {

export std::string_view trim_pem(std::string_view text)
{
    auto start = text.find_first_not_of(whitespace);
    if (start == text.npos) return {};
    return text.substr(start, text.find_last_not_of(whitespace) - start + 1);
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
