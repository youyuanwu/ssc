module;

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>

module ssc.x509.backend:windows_names;
import std;
import :types;

namespace ssc::x509::detail::windows {

template<class Code = certificate_errc>
std::unexpected<error> win_error(std::string_view operation, Code code = certificate_errc::invalid_encoding)
{
    auto native = GetLastError();
    return std::unexpected(error{code, operation, error_source::crypt32, native});
}

template<class T>
auto decode_object(LPCSTR type, byte_view input)
{
    T* data = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, type, reinterpret_cast<const BYTE*>(input.data()),
        static_cast<DWORD>(input.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &data, &size)) {
        data = nullptr;
    }
    return std::unique_ptr<T, decltype(&LocalFree)>(data, LocalFree);
}

result<std::string> utf8(std::wstring_view value)
{
    if (value.empty()) return std::string{};
    int length = static_cast<int>(value.size());
    int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, nullptr, 0, nullptr, nullptr);
    if (!size) return win_error("WideCharToMultiByte");
    std::string text(size, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), length, text.data(), size, nullptr, nullptr)) {
        return win_error("WideCharToMultiByte");
    }
    return text;
}

result<distinguished_name> decode_name(byte_view input)
{
    auto name = decode_object<CERT_NAME_INFO>(X509_UNICODE_NAME, input);
    if (!name) return win_error("CryptDecodeObjectEx(X509_UNICODE_NAME)");
    std::vector<relative_distinguished_name> rdns;
    for (DWORD i = 0; i < name->cRDN; ++i) {
        const auto& set = name->rgRDN[i];
        auto& rdn = rdns.emplace_back();
        for (DWORD j = 0; j < set.cRDNAttr; ++j) {
            const auto& field = set.rgRDNAttr[j];
            auto& attr = rdn.emplace_back();
            attr.oid = field.pszObjId;
            if (IS_CERT_RDN_CHAR_STRING(field.dwValueType)) {
                auto text = utf8({reinterpret_cast<const wchar_t*>(field.Value.pbData),
                    field.Value.cbData / sizeof(wchar_t)});
                if (!text) return std::unexpected(text.error());
                attr.text = std::move(*text);
            }
        }
    }
    return certificate_impl::make_name(input, std::move(rdns));
}

}
