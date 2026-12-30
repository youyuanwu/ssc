module;

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>

module ssc.encoding.base64:windows;
import std;
import ssc.core;

namespace ssc::encoding {

static std::unexpected<error> crypt_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::crypt32, GetLastError()});
}

result<void> cng_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size)
{
    DWORD count = static_cast<DWORD>(output.size());
    if (!CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, reinterpret_cast<BYTE*>(output.data()),
        &count, nullptr, nullptr)) return crypt_failure("CryptStringToBinaryA");
    if (count != size) return std::unexpected(error{ssc::errc::provider_failure, "CryptStringToBinaryA size"});
    return {};
}

result<void> cng_encode_base64_lines(byte_view input, std::span<char> output)
{
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR;
    DWORD length = static_cast<DWORD>(output.size());
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size()),
        flags, output.data(), &length)) {
        return crypt_failure("CryptBinaryToStringA");
    }
    if (length + 1 != output.size()) return std::unexpected(error{ssc::errc::provider_failure, "CryptBinaryToStringA size"});
    return {};
}

}
