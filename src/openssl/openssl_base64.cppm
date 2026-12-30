module ssc.encoding.base64:openssl;
import std;
import ssc.native.openssl;
import ssc.core;

using namespace ssc::native::openssl;

namespace ssc::encoding {

static std::unexpected<error> base64_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

using base64_context = std::unique_ptr<EVP_ENCODE_CTX, decltype(&EVP_ENCODE_CTX_free)>;

result<void> openssl_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size)
{
    base64_context ctx(EVP_ENCODE_CTX_new(), EVP_ENCODE_CTX_free);
    if (!ctx) return base64_failure("EVP_ENCODE_CTX_new");
    EVP_DecodeInit(ctx.get());
    auto data = reinterpret_cast<unsigned char*>(output.data());
    int written = 0, tail = 0;
    if (EVP_DecodeUpdate(ctx.get(), data, &written, reinterpret_cast<const unsigned char*>(text.data()),
        static_cast<int>(text.size())) < 0) return base64_failure("EVP_DecodeUpdate");
    if (EVP_DecodeFinal(ctx.get(), data + written, &tail) != 1) return base64_failure("EVP_DecodeFinal");
    if (static_cast<std::size_t>(written + tail) != size) {
        return std::unexpected(error{ssc::errc::provider_failure, "EVP_DecodeUpdate size"});
    }
    return {};
}

result<void> openssl_encode_base64_lines(byte_view der, std::span<char> output)
{
    base64_context ctx(EVP_ENCODE_CTX_new(), EVP_ENCODE_CTX_free);
    if (!ctx) return base64_failure("EVP_ENCODE_CTX_new");
    EVP_EncodeInit(ctx.get());
    auto data = reinterpret_cast<unsigned char*>(output.data());
    int written = 0, tail = 0;
    if (EVP_EncodeUpdate(ctx.get(), data, &written, reinterpret_cast<const unsigned char*>(der.data()),
        static_cast<int>(der.size())) != 1) return base64_failure("EVP_EncodeUpdate");
    EVP_EncodeFinal(ctx.get(), data + written, &tail);
    if (static_cast<std::size_t>(written + tail) + 1 != output.size()) {
        return std::unexpected(error{ssc::errc::provider_failure, "EVP_EncodeUpdate size"});
    }
    return {};
}

}
