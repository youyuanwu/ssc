module ssc.x509.backend:windows_names;
import std;
import ssc.native.windows;
import ssc.x509.der;
import :types;

using namespace ssc::native::windows;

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

bool valid_utf8(std::string_view text)
{
    return text.empty() || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
        static_cast<int>(text.size()), nullptr, 0) != 0;
}

result<std::string> hostname_cn(byte_view subject)
{
    // X509_UNICODE_NAME rejects interior NULs even in unrelated attributes.
    // Keep the original RDNs until the single eligible CN has been selected.
    auto sets = decode_object<CRYPT_SEQUENCE_OF_ANY>(X509_SEQUENCE_OF_ANY, subject);
    if (!sets) return win_error("CryptDecodeObjectEx(subject RDNs)");
    std::optional<der::element> cn;
    for (const auto& blob : std::span(sets->rgValue, sets->cValue)) {
        auto set = der::reader(std::as_bytes(std::span(blob.pbData, blob.cbData))).take();
        if (!set || set->tag != 0x31 || set->value.empty()) return der::invalid("X.500 RDN");
        der::reader entries(set->value);
        bool first = true;
        while (!entries.empty()) {
            auto field = der::take_name_field(entries);
            if (!field) return std::unexpected(field.error());
            constexpr std::byte common_name[]{std::byte{0x55}, std::byte{0x04}, std::byte{0x03}};
            if (std::ranges::equal(field->oid, common_name)) {
                if (cn || !first || !entries.empty()) return std::string{};
                cn = field->value;
            }
            first = false;
        }
    }
    if (!cn || cn->value.empty()) return std::string{};
    std::string_view text(reinterpret_cast<const char*>(cn->value.data()), cn->value.size());
    auto allowed = certificate_impl::check_hostname_cn(cn->tag, text);
    if (!allowed) return std::unexpected(allowed.error());
    if (!*allowed) return std::string{};
    if (cn->tag == 0x0c && !valid_utf8(text)) {
        return win_error("MultiByteToWideChar(CN)");
    }
    if (cn->tag != 0x1e) return std::string(text);

    // BMPString uses big-endian UCS-2, not UTF-16 surrogate pairs.
    if (text.size() % 2) return der::invalid("CN BMPString");
    std::wstring bmp(text.size() / 2, L'\0');
    std::memcpy(bmp.data(), text.data(), text.size());
    for (auto& unit : bmp) {
        unit = std::byteswap(unit);
        if (unit >= 0xd800 && unit <= 0xdfff) return der::invalid("CN BMPString");
    }
    return utf8(bmp);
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

// CertCompareCertificateName compares encoded bytes. Compare Crypt32-decoded
// attributes instead, preserving RDN order but not order within an RDN set.
static auto canonical_rdn(const relative_distinguished_name& rdn)
{
    std::vector<std::tuple<std::string_view, bool, std::string>> fields;
    for (const auto& attr : rdn) {
        auto tag = der::octet(attr.encoded_value.front());
        if (!attr.text || (tag != 0x0c && tag != 0x13 && tag != 0x14 && tag != 0x16 &&
            tag != 0x1a && tag != 0x1c && tag != 0x1e)) {
            fields.emplace_back(attr.oid, false, std::string(reinterpret_cast<const char*>(attr.encoded_value.data()),
                attr.encoded_value.size()));
            continue;
        }
        std::string value;
        bool space = false;
        for (char c : *attr.text) {
            if (c == ' ' || (c >= '\t' && c <= '\r')) {
                space = !value.empty();
                continue;
            }
            if (space) value.push_back(' ');
            space = false;
            value.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c);
        }
        fields.emplace_back(attr.oid, true, std::move(value));
    }
    std::ranges::sort(fields);
    return fields;
}

result<bool> same_name(byte_view encoded, byte_view candidate)
{
    if (std::ranges::equal(encoded, candidate)) return true;
    auto left = decode_name(encoded);
    if (!left) return std::unexpected(left.error());
    auto right = decode_name(candidate);
    if (!right) return std::unexpected(right.error());
    return std::ranges::equal(left->rdns(), right->rdns(), std::ranges::equal_to{}, canonical_rdn, canonical_rdn);
}

}
