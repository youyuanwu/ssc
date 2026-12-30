module ssc.encoding.base64;
import std;
import ssc.crypto;
#ifdef SSC_ENABLE_CNG
import :windows;
#endif
#ifdef SSC_ENABLE_OPENSSL
import :openssl;
#endif

namespace ssc::encoding {

result<void> decode_base64(provider choice, std::string_view text, std::span<std::byte> output,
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

}
