#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#include <bit>
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
import std;
#endif

namespace ssc::x509::detail {

static result<bytes> encode(LPCSTR type, const void* object, DWORD flags = 0)
{
    BYTE* data = nullptr;
    DWORD size = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, type, object, flags | CRYPT_ENCODE_ALLOC_FLAG,
        nullptr, &data, &size)) {
        return std::unexpected(error{errc::provider_failure, "CryptEncodeObjectEx", error_source::crypt32, GetLastError()});
    }
    std::unique_ptr<BYTE, decltype(&LocalFree)> owner(data, LocalFree);
    return copy_bytes(data, size);
}

static CRYPT_DATA_BLOB blob(byte_view data)
{
    return {static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(data.data()))};
}

extern "C++" result<bytes> windows_subject(const subject_fields& fields)
{
    std::vector<std::wstring> values(fields.size());
    std::vector<CERT_RDN_ATTR> attributes(fields.size());
    std::vector<CERT_RDN> rdns(fields.size());
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto& [oid, text] = fields[i];
        auto& wide = values[i];
        wide.resize(text.size());
        int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
            wide.data(), static_cast<int>(wide.size()));
        if (!length) return std::unexpected(error{errc::invalid_argument, "subject UTF-8", error_source::win32, GetLastError()});
        wide.resize(length);
        auto& attr = attributes[i];
        attr.pszObjId = const_cast<char*>(oid.c_str());
        attr.dwValueType = oid == szOID_COUNTRY_NAME ? CERT_RDN_PRINTABLE_STRING : CERT_RDN_UTF8_STRING;
        attr.Value = blob(std::as_bytes(std::span(wide)));
        rdns[i] = {1, &attr};
    }
    CERT_NAME_INFO name{static_cast<DWORD>(rdns.size()), rdns.data()};
    return encode(X509_UNICODE_NAME, &name);
}

static result<bytes> encode_extension(const request_extension& ext)
{
    if (auto bc = std::get_if<basic_constraints>(&ext)) {
        CERT_BASIC_CONSTRAINTS2_INFO info{bc->certificate_authority, bc->path_length.has_value(),
            bc->path_length.value_or(0)};
        return encode(X509_BASIC_CONSTRAINTS2, &info);
    }
    if (auto usage = std::get_if<key_usage>(&ext)) {
        auto flags = std::to_underlying(usage->flags);
        BYTE data[]{static_cast<BYTE>(flags), static_cast<BYTE>(flags >> 8)};
        DWORD count = data[1] ? 2 : 1;
        CRYPT_BIT_BLOB bits{count, data, static_cast<DWORD>(std::countr_zero(data[count - 1]))};
        return encode(X509_KEY_USAGE, &bits);
    }
    if (auto eku = std::get_if<enhanced_key_usage>(&ext)) {
        std::vector<LPSTR> ids;
        for (const auto& oid : eku->purposes) ids.push_back(const_cast<char*>(oid.c_str()));
        CERT_ENHKEY_USAGE purposes{static_cast<DWORD>(ids.size()), ids.data()};
        return encode(X509_ENHANCED_KEY_USAGE, &purposes);
    }
    if (auto san = std::get_if<subject_alternative_name>(&ext)) {
        std::vector<std::wstring> dns;
        dns.reserve(san->dns_names.size());
        std::vector<CERT_ALT_NAME_ENTRY> names;
        for (const auto& text : san->dns_names) {
            auto& entry = names.emplace_back();
            entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entry.pwszDNSName = dns.emplace_back(text.begin(), text.end()).data();
        }
        for (const auto& ip : san->ip_addresses) {
            auto& entry = names.emplace_back();
            entry.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            entry.IPAddress = blob(ip);
        }
        CERT_ALT_NAME_INFO info{static_cast<DWORD>(names.size()), names.data()};
        return encode(X509_ALTERNATE_NAME, &info);
    }
    auto id = blob(std::get<subject_key_identifier>(ext).key_identifier);
    return encode(X509_OCTET_STRING, &id);
}

static FILETIME file_time(std::chrono::sys_seconds time)
{
    using namespace std::chrono;
    auto ticks = static_cast<std::uint64_t>((time - sys_days{year{1601}/January/1}).count()) * 10'000'000;
    return {static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
}

extern "C++" result<bytes> windows_self_sign(const issuance& request)
{
    auto key = request.signer.public_key();
    if (!key) return std::unexpected(key.error());
    auto spki = key->export_subject_public_key_info();
    CERT_PUBLIC_KEY_INFO* public_info = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, reinterpret_cast<const BYTE*>(spki.data()),
        static_cast<DWORD>(spki.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &public_info, &size)) {
        return std::unexpected(error{errc::provider_failure, "CryptDecodeObjectEx(SPKI)", error_source::crypt32, GetLastError()});
    }
    std::unique_ptr<CERT_PUBLIC_KEY_INFO, decltype(&LocalFree)> owner(public_info, LocalFree);
    CERT_INFO info{};
    info.dwVersion = CERT_V3;
    // Crypt32 treats the serial as a signed little-endian integer.
    BYTE serial[9]{};
    for (unsigned i = 0; i < 8; ++i) serial[i] = static_cast<BYTE>(request.serial >> (8 * i));
    info.SerialNumber = {sizeof(serial), serial};
    info.Subject = info.Issuer = blob(request.subject);
    info.SubjectPublicKeyInfo = *public_info;
    info.NotBefore = file_time(request.not_before);
    info.NotAfter = file_time(request.not_after);
    char rsa[] = szOID_RSA_SSA_PSS;
    char pkcs1[] = szOID_RSA_SHA256RSA;
    char ec[] = szOID_ECDSA_SHA256;
    bytes parameters;
    if (request.scheme == crypto::signature_scheme::rsa_pss_sha256) {
        char sha256[] = szOID_NIST_sha256;
        char mgf1[] = szOID_RSA_MGF1;
        CRYPT_ALGORITHM_IDENTIFIER hash{sha256, {}};
        CRYPT_RSA_SSA_PSS_PARAMETERS pss{hash, {mgf1, hash}, 32, PKCS_RSA_SSA_PSS_TRAILER_FIELD_BC};
        auto encoded = encode(PKCS_RSA_SSA_PSS_PARAMETERS, &pss);
        if (!encoded) return std::unexpected(encoded.error());
        parameters = std::move(*encoded);
        info.SignatureAlgorithm = {rsa, blob(parameters)};
    } else if (request.scheme == crypto::signature_scheme::rsa_pkcs1_sha256) {
        parameters = {std::byte{5}, std::byte{0}};
        info.SignatureAlgorithm = {pkcs1, blob(parameters)};
    } else {
        info.SignatureAlgorithm.pszObjId = ec;
    }
    std::vector<bytes> values;
    std::vector<CERT_EXTENSION> extensions;
    values.reserve(request.extensions.size());
    for (const auto& [ext, critical] : request.extensions) {
        auto value = encode_extension(ext);
        if (!value) return std::unexpected(value.error());
        auto oid = std::visit([](const auto& item) { return item.oid; }, ext);
        extensions.push_back({const_cast<char*>(oid.data()), critical, blob(values.emplace_back(std::move(*value)))});
    }
    info.cExtension = static_cast<DWORD>(extensions.size());
    info.rgExtension = extensions.data();
    auto tbs = encode(X509_CERT_TO_BE_SIGNED, &info);
    if (!tbs) return std::unexpected(tbs.error());
    auto signature = request.signer.sign(request.scheme, *tbs);
    if (!signature) return std::unexpected(signature.error());
    CERT_SIGNED_CONTENT_INFO cert{blob(*tbs), info.SignatureAlgorithm,
        {static_cast<DWORD>(signature->size()), reinterpret_cast<BYTE*>(signature->data()), 0}};
    return encode(X509_CERT, &cert, CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG);
}

}
