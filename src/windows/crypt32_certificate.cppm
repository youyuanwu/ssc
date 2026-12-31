module ssc.x509.backend:windows_certificate;
import std;
import ssc.native.windows;
import :types;
import :windows_names;
import ssc.crypto.windows;
import ssc.x509.der;

using namespace ssc::native::windows;

namespace ssc::x509::detail::windows {

std::vector<LPSTR> purpose_ids(std::span<const std::string> purposes)
{
    // Crypt32 borrows the OID strings but declares its input array as LPSTR*.
    std::vector<LPSTR> ids;
    ids.reserve(purposes.size());
    for (const auto& oid : purposes) ids.push_back(const_cast<char*>(oid.c_str()));
    return ids;
}

FILETIME file_time(std::chrono::sys_seconds time)
{
    using namespace std::chrono;
    auto ticks = static_cast<std::uint64_t>((time - sys_days{year{1601}/January/1}).count()) * 10'000'000;
    return {static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
}

std::chrono::sys_seconds from_file_time(FILETIME time)
{
    using namespace std::chrono;
    auto ticks = (std::uint64_t{time.dwHighDateTime} << 32) | time.dwLowDateTime;
    return sys_days(year{1601}/January/1) + seconds(ticks / 10'000'000);
}

bool has_key_property(PCCERT_CONTEXT cert) noexcept
{
    for (DWORD id = CertEnumCertificateContextProperties(cert, 0); id;
         id = CertEnumCertificateContextProperties(cert, id)) {
        if (id == CERT_KEY_PROV_INFO_PROP_ID || id == CERT_KEY_CONTEXT_PROP_ID ||
            id == CERT_KEY_PROV_HANDLE_PROP_ID || id == CERT_NCRYPT_KEY_HANDLE_PROP_ID ||
            id == CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID) return true;
    }
    return false;
}

struct windows_certificate final : certificate_impl {
    using owner = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
    windows_certificate(provider_context ctx, certificate_limits limits, owner cert)
        : certificate_impl(ctx, limits, crypt32_backend), cert_(std::move(cert)) {}

    PCCERT_CONTEXT get() const noexcept { return cert_.get(); }
    result<chain_status_flags> unknown_revocation_flags() const override
    {
        // Crypt32 distinguishes no advertised source from an unavailable one.
        // Query the URL array size from the extensions only; never retrieve a URL.
        DWORD size = 0;
        if (CryptGetObjectUrl(URL_OID_CERTIFICATE_OCSP_AND_CRL_DIST_POINT, const_cast<CERT_CONTEXT*>(get()),
            CRYPT_GET_URL_FROM_EXTENSION, nullptr, &size, nullptr, nullptr, nullptr)) {
            return chain_status_flags::revocation_status_unknown | chain_status_flags::offline_revocation;
        }
        if (GetLastError() == static_cast<DWORD>(CRYPT_E_NOT_FOUND)) return chain_status_flags::revocation_status_unknown;
        return win_error("CryptGetObjectUrl", errc::provider_failure);
    }

    bool has_native_key() const noexcept override { return has_key_property(get()); }
    result<crypto::private_key> acquire_native_key(crypto::signature_scheme scheme, unsigned bits,
        byte_view spki) const override
    {
        return crypto::detail::acquire_ncrypt_key(context, get(), scheme, bits, spki,
            crypto::detail::ncrypt_operation::sign);
    }
    result<crypto::private_key> acquire_rsa_decryption_key(unsigned bits, byte_view spki) const override
    {
        return crypto::detail::acquire_ncrypt_key(context, get(), crypto::signature_scheme::rsa_pss_sha256,
            bits, spki, crypto::detail::ncrypt_operation::decrypt);
    }

    byte_view encoded() const noexcept override
    {
        return std::as_bytes(std::span(cert_->pbCertEncoded, cert_->cbCertEncoded));
    }

    result<bytes> legacy_sha1_thumbprint() const override
    {
        bytes value(20);
        DWORD size = static_cast<DWORD>(value.size());
        if (!CryptHashCertificate2(BCRYPT_SHA1_ALGORITHM, 0, nullptr, cert_->pbCertEncoded,
            cert_->cbCertEncoded, reinterpret_cast<BYTE*>(value.data()), &size)) {
            return win_error("CryptHashCertificate2(SHA1)", errc::provider_failure);
        }
        if (size != value.size()) return std::unexpected(error{errc::provider_failure, "SHA1 thumbprint size"});
        return value;
    }

    unsigned version() const noexcept override { return cert_->pCertInfo->dwVersion + 1; }
    result<std::string> signature_algorithm() const override
    {
        return std::string(cert_->pCertInfo->SignatureAlgorithm.pszObjId);
    }

    result<std::string> key_algorithm() const override
    {
        return std::string(cert_->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId);
    }

    result<unsigned> key_size() const override
    {
        auto bits = CertGetPublicKeyLength(X509_ASN_ENCODING, &cert_->pCertInfo->SubjectPublicKeyInfo);
        if (!bits) return win_error("CertGetPublicKeyLength");
        return bits;
    }

    result<byte_view> encoded_name(bool for_issuer) const override
    {
        const auto& name = for_issuer ? cert_->pCertInfo->Issuer : cert_->pCertInfo->Subject;
        return std::as_bytes(std::span(name.pbData, name.cbData));
    }

    result<bool> matches_name(bool for_issuer, byte_view candidate) const override
    {
        return encoded_name(for_issuer).and_then([&](byte_view name) { return same_name(name, candidate); });
    }

    result<distinguished_name> subject() const override { return encoded_name(false).and_then(decode_name); }
    result<distinguished_name> issuer() const override { return encoded_name(true).and_then(decode_name); }
    result<std::string> hostname_common_name() const override { return encoded_name(false).and_then(hostname_cn); }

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
            return std::unexpected(error{certificate_errc::duplicate_extension, "duplicate extension"});
        }
        return extension{id, ext->fCritical != false, copy_bytes(ext->Value.pbData, ext->Value.cbData)};
    }

    result<std::vector<extension>> extensions() const override
    {
        const auto& info = *cert_->pCertInfo;
        std::vector<extension> entries;
        entries.reserve(info.cExtension);
        for (DWORD i = 0; i < info.cExtension; ++i) {
            const auto& ext = info.rgExtension[i];
            entries.push_back({ext.pszObjId, ext.fCritical != false, copy_bytes(ext.Value.pbData, ext.Value.cbData)});
        }
        return entries;
    }

private:
    owner cert_;
};

result<void> check_certificate(const CERT_INFO& info)
{
    if (info.dwVersion > CERT_V3 || (info.dwVersion < CERT_V3 && info.cExtension) ||
        (info.dwVersion == CERT_V1 && (info.IssuerUniqueId.cbData || info.SubjectUniqueId.cbData))) {
        return der::invalid("certificate version");
    }
    const auto& number = info.SerialNumber;
    if (!number.cbData || (number.pbData[number.cbData - 1] & 0x80)) return der::invalid("serial number");
    return {};
}

}
