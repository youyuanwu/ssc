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

static result<distinguished_name> decode_name(byte_view input)
{
    auto name = decode_object<CERT_NAME_INFO>(X509_NAME, input);
    if (!name) return win_error("CryptDecodeObjectEx(X509_NAME)");
    std::vector<relative_distinguished_name> rdns;
    for (DWORD i = 0; i < name->cRDN; ++i) {
        const auto& set = name->rgRDN[i];
        auto& rdn = rdns.emplace_back();
        for (DWORD j = 0; j < set.cRDNAttr; ++j) {
            rdn.emplace_back().oid = set.rgRDNAttr[j].pszObjId;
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

    result<distinguished_name> subject() const override
    {
        const auto& name = cert_->pCertInfo->Subject;
        return decode_name(std::as_bytes(std::span(name.pbData, name.cbData)));
    }

    result<distinguished_name> issuer() const override
    {
        const auto& name = cert_->pCertInfo->Issuer;
        return decode_name(std::as_bytes(std::span(name.pbData, name.cbData)));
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

static result<certificate_ptr> load_crypt32(provider_context ctx, certificate_limits limits, bytes&& input)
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
    value.ca = bc->fCA != FALSE;
    if (bc->fPathLenConstraint) value.path_length = bc->dwPathLenConstraint;
    return {};
}

static result<void> usage(byte_view input, key_usage& value)
{
    auto bits = decode_object<CRYPT_BIT_BLOB>(X509_KEY_USAGE, input);
    if (!bits) return win_error("CryptDecodeObjectEx(X509_KEY_USAGE)");
    if (bits->cbData != 1 && bits->cbData != 2) return der::invalid("key usage");
    auto first = bits->pbData[0];
    value.digital_signature = first & CERT_DIGITAL_SIGNATURE_KEY_USAGE;
    value.content_commitment = first & CERT_NON_REPUDIATION_KEY_USAGE;
    value.key_encipherment = first & CERT_KEY_ENCIPHERMENT_KEY_USAGE;
    value.data_encipherment = first & CERT_DATA_ENCIPHERMENT_KEY_USAGE;
    value.key_agreement = first & CERT_KEY_AGREEMENT_KEY_USAGE;
    value.key_cert_sign = first & CERT_KEY_CERT_SIGN_KEY_USAGE;
    value.crl_sign = first & CERT_CRL_SIGN_KEY_USAGE;
    value.encipher_only = first & CERT_ENCIPHER_ONLY_KEY_USAGE;
    value.decipher_only = bits->cbData == 2 && (bits->pbData[1] & CERT_DECIPHER_ONLY_KEY_USAGE);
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
    constraints, usage, purposes, alt_names};

}
