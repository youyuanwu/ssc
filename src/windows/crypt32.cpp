#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#include "../der.hpp"
#include <algorithm>
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
import std;
import ssc.x509.der;
#endif

namespace ssc::x509::detail {

static std::unexpected<error> win_error(std::string_view operation, errc code = errc::invalid_data)
{
    return std::unexpected(error{code, operation, error_source::crypt32, GetLastError()});
}

static result<bytes> decode_base64(std::string_view text, std::size_t size)
{
    bytes output(size);
    DWORD count = static_cast<DWORD>(size);
    if (!CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, reinterpret_cast<BYTE*>(output.data()),
        &count, nullptr, nullptr)) return win_error("CryptStringToBinaryA");
    if (count != size) return der::invalid("PEM base64");
    return output;
}

static result<std::string> encode_pem(byte_view input)
{
    auto data = reinterpret_cast<const BYTE*>(input.data());
    auto size = static_cast<DWORD>(input.size());
    constexpr DWORD flags = CRYPT_STRING_BASE64HEADER | CRYPT_STRING_NOCR;
    DWORD length = 0;
    if (!CryptBinaryToStringA(data, size, flags, nullptr, &length)) {
        return win_error("CryptBinaryToStringA", errc::provider_failure);
    }
    std::string pem(length, '\0');
    if (!CryptBinaryToStringA(data, size, flags, pem.data(), &length)) {
        return win_error("CryptBinaryToStringA", errc::provider_failure);
    }
    pem.resize(length);
    return pem;
}

template<class T>
static auto decode_object(LPCSTR type, byte_view input)
{
    T* data = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, type, reinterpret_cast<const BYTE*>(input.data()),
        static_cast<DWORD>(input.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &data, &size)) {
        data = nullptr;
    }
    return std::unique_ptr<T, decltype(&LocalFree)>(data, LocalFree);
}

static result<std::string> utf8(std::wstring_view value)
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

static result<distinguished_name> decode_name(byte_view input)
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

static std::chrono::sys_seconds from_file_time(FILETIME time)
{
    using namespace std::chrono;
    auto ticks = (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
    return sys_days(year{1601}/January/1) + seconds(ticks / 10'000'000);
}

struct windows_certificate final : certificate_impl {
    using owner = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
    windows_certificate(provider_context ctx, certificate_limits limits, owner cert)
        : certificate_impl(ctx, limits, crypt32_backend), cert_(std::move(cert)) {}

    byte_view encoded() const noexcept override
    {
        return std::as_bytes(std::span(cert_->pbCertEncoded, cert_->cbCertEncoded));
    }

    unsigned version() const noexcept override { return cert_->pCertInfo->dwVersion + 1; }
    result<std::string> signature_algorithm() const override
    {
        return std::string(cert_->pCertInfo->SignatureAlgorithm.pszObjId);
    }

    result<byte_view> encoded_name(bool for_issuer) const override
    {
        const auto& name = for_issuer ? cert_->pCertInfo->Issuer : cert_->pCertInfo->Subject;
        return std::as_bytes(std::span(name.pbData, name.cbData));
    }

    result<distinguished_name> subject() const override { return encoded_name(false).and_then(decode_name); }
    result<distinguished_name> issuer() const override { return encoded_name(true).and_then(decode_name); }

    result<std::string> attribute(const char* oid, bool for_issuer) const override
    {
        // Request the DN attribute only; SSC has already checked alternative names.
        auto read = [&](wchar_t* buffer, DWORD count) {
            return CertGetNameStringW(cert_.get(), CERT_NAME_ATTR_TYPE,
                for_issuer ? CERT_NAME_ISSUER_FLAG : 0, const_cast<char*>(oid), buffer, count);
        };
        DWORD size = read(nullptr, 0);
        if (!size) return win_error("CertGetNameStringW");
        std::wstring text(size, L'\0');
        if (read(text.data(), size) != size) return win_error("CertGetNameStringW");
        text.pop_back();
        return utf8(text);
    }

    result<bytes> serial_number() const override
    {
        const auto& number = cert_->pCertInfo->SerialNumber;
        auto serial = copy_bytes(number.pbData, number.cbData);
        if (serial.size() > 1 && serial.back() == std::byte{}) serial.pop_back();
        std::ranges::reverse(serial);
        return serial;
    }

    result<std::chrono::sys_seconds> not_before() const override { return from_file_time(cert_->pCertInfo->NotBefore); }
    result<std::chrono::sys_seconds> not_after() const override { return from_file_time(cert_->pCertInfo->NotAfter); }

    result<std::optional<extension>> find_extension(const std::string& id) const override
    {
        const auto& info = *cert_->pCertInfo;
        auto ext = CertFindExtension(id.c_str(), info.cExtension, info.rgExtension);
        if (!ext) return std::optional<extension>{};
        auto remaining = info.cExtension - static_cast<DWORD>(ext - info.rgExtension) - 1;
        if (remaining && CertFindExtension(id.c_str(), remaining, ext + 1)) {
            return der::invalid("duplicate extension");
        }
        return extension{id, ext->fCritical != FALSE, copy_bytes(ext->Value.pbData, ext->Value.cbData)};
    }

    result<std::vector<extension>> extensions() const override
    {
        const auto& info = *cert_->pCertInfo;
        std::vector<extension> entries;
        entries.reserve(info.cExtension);
        for (DWORD i = 0; i < info.cExtension; ++i) {
            const auto& ext = info.rgExtension[i];
            entries.push_back({ext.pszObjId, ext.fCritical != FALSE, copy_bytes(ext.Value.pbData, ext.Value.cbData)});
        }
        return entries;
    }

private:
    owner cert_;
};

static result<certificate_ptr> load_crypt32(provider_context ctx, certificate_limits limits,
    byte_view input, bytes*)
{
    windows_certificate::owner cert(CertCreateCertificateContext(X509_ASN_ENCODING,
        reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size())), CertFreeCertificateContext);
    if (!cert) return win_error("CertCreateCertificateContext");
    const auto& info = *cert->pCertInfo;
    if (info.dwVersion > CERT_V3 || (info.dwVersion < CERT_V3 && info.cExtension) ||
        (info.dwVersion == CERT_V1 && (info.IssuerUniqueId.cbData || info.SubjectUniqueId.cbData))) {
        return der::invalid("certificate version");
    }
    const auto& number = info.SerialNumber;
    if (!number.cbData || (number.pbData[number.cbData - 1] & 0x80)) return der::invalid("serial number");
    return std::make_shared<windows_certificate>(ctx, limits, std::move(cert));
}

static result<void> constraints(byte_view input, basic_constraints& value)
{
    auto bc = decode_object<CERT_BASIC_CONSTRAINTS2_INFO>(X509_BASIC_CONSTRAINTS2, input);
    if (!bc) return win_error("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)");
    value.certificate_authority = bc->fCA != FALSE;
    if (bc->fPathLenConstraint) value.path_length = bc->dwPathLenConstraint;
    return {};
}

static result<void> usage(byte_view input, key_usage& value)
{
    auto bits = decode_object<CRYPT_BIT_BLOB>(X509_KEY_USAGE, input);
    if (!bits) return win_error("CryptDecodeObjectEx(X509_KEY_USAGE)");
    return read_usage(bits->pbData, bits->cbData, value);
}

static result<void> subject_id(byte_view input, subject_key_identifier& value)
{
    auto id = decode_object<CRYPT_DATA_BLOB>(X509_OCTET_STRING, input);
    if (!id) return win_error("CryptDecodeObjectEx(X509_OCTET_STRING)");
    value.key_identifier = copy_bytes(id->pbData, id->cbData);
    return {};
}

static result<void> authority_id(byte_view input, authority_key_identifier& value)
{
    auto id = decode_object<CERT_AUTHORITY_KEY_ID2_INFO>(X509_AUTHORITY_KEY_ID2, input);
    if (!id) return win_error("CryptDecodeObjectEx(X509_AUTHORITY_KEY_ID2)");
    if (id->KeyId.cbData) value.key_identifier = copy_bytes(id->KeyId.pbData, id->KeyId.cbData);
    const auto& issuer = id->AuthorityCertIssuer;
    if (issuer.cAltEntry == 1 && issuer.rgAltEntry[0].dwAltNameChoice == CERT_ALT_NAME_DIRECTORY_NAME) {
        const auto& blob = issuer.rgAltEntry[0].DirectoryName;
        auto name = decode_name(std::as_bytes(std::span(blob.pbData, blob.cbData)));
        if (!name) return std::unexpected(name.error());
        value.named_issuer = std::move(*name);
    }
    return {};
}

static result<void> purposes(byte_view input, enhanced_key_usage& value)
{
    auto eku = decode_object<CERT_ENHKEY_USAGE>(X509_ENHANCED_KEY_USAGE, input);
    if (!eku) return win_error("CryptDecodeObjectEx(X509_ENHANCED_KEY_USAGE)");
    for (DWORD i = 0; i < eku->cUsageIdentifier; ++i) value.purposes.emplace_back(eku->rgpszUsageIdentifier[i]);
    return {};
}

static result<void> alt_names(byte_view input, subject_alternative_name& value)
{
    auto names = decode_object<CERT_ALT_NAME_INFO>(X509_ALTERNATE_NAME, input);
    if (!names) return win_error("CryptDecodeObjectEx(X509_ALTERNATE_NAME)");
    if (!names->cAltEntry) return der::invalid("subject alternative name");
    // Crypt32 returns NUL-terminated strings and drops the original GeneralName tags.
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("subject alternative name");
    der::reader raw(sequence->value);
    for (DWORD i = 0; i < names->cAltEntry; ++i) {
        auto item = raw.take();
        const auto& entry = names->rgAltEntry[i];
        if (!item || item->value.empty() || (item->tag & 31) + 1 != entry.dwAltNameChoice) {
            return der::invalid("GeneralName");
        }
        switch (entry.dwAltNameChoice) {
        case CERT_ALT_NAME_DNS_NAME:
        case CERT_ALT_NAME_RFC822_NAME:
        case CERT_ALT_NAME_URL: {
            auto kind = entry.dwAltNameChoice;
            auto text = kind == CERT_ALT_NAME_DNS_NAME ? entry.pwszDNSName :
                kind == CERT_ALT_NAME_RFC822_NAME ? entry.pwszRfc822Name : entry.pwszURL;
            if (!text || !std::ranges::equal(std::wstring_view(text), item->value,
                [](wchar_t c, std::byte b) { return c < 128 && c == der::octet(b); })) {
                return der::invalid("GeneralName text");
            }
            auto& out = kind == CERT_ALT_NAME_DNS_NAME ? value.dns_names :
                kind == CERT_ALT_NAME_RFC822_NAME ? value.emails : value.uris;
            out.emplace_back(reinterpret_cast<const char*>(item->value.data()), item->value.size());
            break;
        }
        case CERT_ALT_NAME_IP_ADDRESS:
            if (entry.IPAddress.cbData != 4 && entry.IPAddress.cbData != 16) return der::invalid("IP address");
            value.ip_addresses.push_back(copy_bytes(entry.IPAddress.pbData, entry.IPAddress.cbData));
            break;
        default:
            value.other_names.emplace_back(item->encoded.begin(), item->encoded.end());
        }
    }
    if (!raw.empty()) return der::invalid("GeneralName");
    return {};
}

const backend crypt32_backend{decode_base64, encode_pem, load_crypt32, decode_name,
    constraints, usage, purposes, alt_names, subject_id, authority_id};

}
