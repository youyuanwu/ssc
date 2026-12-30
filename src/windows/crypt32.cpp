#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#include "../der.hpp"
#include <algorithm>
#include <map>
#endif

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
import std;
import ssc.x509.der;
#endif

#include "store.hpp"
#include "ncrypt_key.hpp"

namespace ssc::x509::detail {

template<class Code = certificate_errc>
static std::unexpected<error> win_error(std::string_view operation, Code code = certificate_errc::invalid_encoding)
{
    auto native = GetLastError();
    return std::unexpected(error{code, operation, error_source::crypt32, native});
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

static bool has_key_property(PCCERT_CONTEXT cert) noexcept;

struct windows_certificate final : certificate_impl {
    using owner = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
    windows_certificate(provider_context ctx, certificate_limits limits, owner cert)
        : certificate_impl(ctx, limits, crypt32_backend), cert_(std::move(cert)) {}

    PCCERT_CONTEXT get() const noexcept { return cert_.get(); }
    bool has_native_key() const noexcept override { return has_key_property(get()); }
    result<crypto::private_key> acquire_native_key(crypto::signature_scheme scheme, unsigned bits,
        byte_view spki) const override
    {
        return crypto::detail::acquire_ncrypt_key(context, get(), scheme, bits, spki);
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
            return std::unexpected(error{certificate_errc::duplicate_extension, "duplicate extension"});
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

static result<bytes> encode_pkcs7(std::span<const certificate> certificates)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_ENUM_ARCHIVED_FLAG, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    for (const auto& cert : certificates) {
        auto native = static_cast<const windows_certificate&>(backend::native(cert)).get();
        if (!CertAddCertificateLinkToStore(store.get(), native, CERT_STORE_ADD_ALWAYS, nullptr)) {
            return win_error("CertAddCertificateLinkToStore", errc::provider_failure);
        }
    }
    CRYPT_DATA_BLOB blob{};
    auto save = [&] {
        return CertSaveStore(store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            CERT_STORE_SAVE_AS_PKCS7, CERT_STORE_SAVE_TO_MEMORY, &blob, 0);
    };
    if (!save()) return win_error("CertSaveStore", errc::provider_failure);
    bytes output(blob.cbData);
    blob.pbData = reinterpret_cast<BYTE*>(output.data());
    if (!save()) return win_error("CertSaveStore", errc::provider_failure);
    output.resize(blob.cbData);
    return output;
}

static result<void> check_certificate(const CERT_INFO& info)
{
    if (info.dwVersion > CERT_V3 || (info.dwVersion < CERT_V3 && info.cExtension) ||
        (info.dwVersion == CERT_V1 && (info.IssuerUniqueId.cbData || info.SubjectUniqueId.cbData))) {
        return der::invalid("certificate version");
    }
    const auto& number = info.SerialNumber;
    if (!number.cbData || (number.pbData[number.cbData - 1] & 0x80)) return der::invalid("serial number");
    return {};
}

static result<certificate_ptr> load_crypt32(provider_context ctx, certificate_limits limits,
    byte_view input, bytes*)
{
    windows_certificate::owner cert(CertCreateCertificateContext(X509_ASN_ENCODING,
        reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size())), CertFreeCertificateContext);
    if (!cert) return win_error("CertCreateCertificateContext");
    if (auto status = check_certificate(*cert->pCertInfo); !status) return std::unexpected(status.error());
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

static std::unexpected<error> store_error(std::string_view operation, DWORD native = GetLastError())
{
    std::error_code code = errc::provider_failure;
    switch (native) {
    case ERROR_ACCESS_DENIED:
    case E_ACCESSDENIED: code = store_errc::access_denied; break;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case CRYPT_E_NOT_FOUND: code = store_errc::store_not_found; break;
    case CRYPT_E_EXISTS: code = store_errc::already_exists; break;
    }
    return std::unexpected(error{code, operation, error_source::crypt32, native});
}

static bool has_key_property(PCCERT_CONTEXT cert) noexcept
{
    for (DWORD id = CertEnumCertificateContextProperties(cert, 0); id;
         id = CertEnumCertificateContextProperties(cert, id)) {
        if (id == CERT_KEY_PROV_INFO_PROP_ID || id == CERT_KEY_CONTEXT_PROP_ID ||
            id == CERT_KEY_PROV_HANDLE_PROP_ID || id == CERT_NCRYPT_KEY_HANDLE_PROP_ID ||
            id == CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID) return true;
    }
    return false;
}

struct windows_store final : store_impl {
    windows_store(provider_context ctx, store_handle store, std::optional<open_mode> system_mode)
        : store_impl(ctx), store_(std::move(store)), system_mode_(system_mode) {}

    result<void> add(const certificate& cert) override
    {
        if (system_mode_ == open_mode::read_only) {
            return std::unexpected(error{store_errc::read_only, "certificate_store::add"});
        }
        const auto& source = static_cast<const windows_certificate&>(backend::native(cert));
        if (system_mode_) {
            if (cert.has_private_key()) {
                return std::unexpected(error{errc::not_supported, "add certificate with private key"});
            }
            // Do not persist context properties (including SSC's private memory-store metadata).
            if (!CertAddEncodedCertificateToStore(store_.get(), X509_ASN_ENCODING, source.get()->pbCertEncoded,
                source.get()->cbCertEncoded, CERT_STORE_ADD_NEW, nullptr)) {
                return store_error("CertAddEncodedCertificateToStore");
            }
            return {};
        }
        auto found = find_exact(source);
        if (!found) return std::unexpected(found.error());
        if (*found) return std::unexpected(error{store_errc::already_exists, "certificate_store::add"});

        // Allocate before modifying the native store. Never put a key pointer in a context property.
        if (cert.has_private_key() || cert.source_path()) identities_.emplace(next_order_, cert);
        PCCERT_CONTEXT added = nullptr;
        if (!CertAddEncodedCertificateToStore(store_.get(), X509_ASN_ENCODING, source.get()->pbCertEncoded,
            source.get()->cbCertEncoded, CERT_STORE_ADD_ALWAYS, &added)) {
            auto failure = win_error("CertAddEncodedCertificateToStore", errc::provider_failure);
            identities_.erase(next_order_);
            return failure;
        }
        windows_certificate::owner entry(added, CertFreeCertificateContext);
        // Crypt32 does not guarantee enumeration order. Only annotate the private store's copy.
        metadata info{next_order_, source.limits};
        CRYPT_DATA_BLOB blob{sizeof(info), reinterpret_cast<BYTE*>(&info)};
        if (!CertSetCertificateContextProperty(entry.get(), metadata_id, 0, &blob)) {
            auto failure = win_error("CertSetCertificateContextProperty", errc::provider_failure);
            identities_.erase(next_order_);
            if (!CertDeleteCertificateFromStore(entry.release())) {
                return win_error("CertDeleteCertificateFromStore", errc::provider_failure);
            }
            return failure;
        }
        ++next_order_;
        return {};
    }

    result<void> remove(const certificate& cert) override
    {
        if (system_mode_ == open_mode::read_only) {
            return std::unexpected(error{store_errc::read_only, "certificate_store::remove"});
        }
        auto found = find_exact(static_cast<const windows_certificate&>(backend::native(cert)));
        if (!found) return std::unexpected(found.error());
        if (!*found) return std::unexpected(error{store_errc::not_found, "certificate_store::remove"});
        metadata info{};
        if (!identities_.empty()) {
            if (auto status = read_metadata(found->get(), info); !status) return status;
        }
        // CertDeleteCertificateFromStore consumes the context even on failure.
        if (!CertDeleteCertificateFromStore(found->release())) {
            return store_error("CertDeleteCertificateFromStore");
        }
        identities_.erase(info.order);
        return {};
    }

    result<void> copy_to(std::vector<certificate>& entries) const override
    {
        using item = std::pair<std::uint64_t, certificate>;
        std::vector<item> ordered;
        windows_certificate::owner cursor(nullptr, CertFreeCertificateContext);
        for (;;) {
            cursor.reset(CertEnumCertificatesInStore(store_.get(), cursor.release()));
            if (!cursor) {
                auto native = GetLastError();
                if (native == CRYPT_E_NOT_FOUND || native == ERROR_NO_MORE_FILES) break;
                return store_error("CertEnumCertificatesInStore", native);
            }
            metadata info{};
            if (system_mode_) {
                auto encoded = std::as_bytes(std::span(cursor->pbCertEncoded, cursor->cbCertEncoded));
                if (auto checked = der::check(encoded, info.limits); !checked) return checked;
                if (auto checked = check_certificate(*cursor->pCertInfo); !checked) return checked;
            } else {
                if (auto status = read_metadata(cursor.get(), info); !status) return status;
                if (auto it = identities_.find(info.order); it != identities_.end()) {
                    ordered.emplace_back(info.order, it->second);
                    continue;
                }
            }
            windows_certificate::owner copy(CertDuplicateCertificateContext(cursor.get()), CertFreeCertificateContext);
            if (!copy) return win_error("CertDuplicateCertificateContext", errc::provider_failure);
            auto cert = wrap(std::make_shared<windows_certificate>(context, info.limits, std::move(copy)));
            if (system_mode_) entries.push_back(std::move(cert));
            else ordered.emplace_back(info.order, std::move(cert));
        }
        if (system_mode_) return {};
        std::ranges::sort(ordered, {}, &item::first);
        entries.reserve(ordered.size());
        for (auto& entry : ordered) entries.push_back(std::move(entry.second));
        return {};
    }

private:
    struct metadata {
        std::uint64_t order;
        certificate_limits limits;
    };
    static constexpr DWORD metadata_id = CERT_FIRST_USER_PROP_ID;

    static result<void> read_metadata(PCCERT_CONTEXT entry, metadata& info)
    {
        DWORD size = sizeof(info);
        if (!CertGetCertificateContextProperty(entry, metadata_id, &info, &size)) {
            return win_error("CertGetCertificateContextProperty", errc::provider_failure);
        }
        if (size != sizeof(info)) return std::unexpected(error{errc::provider_failure, "memory store metadata"});
        return {};
    }

    result<windows_certificate::owner> find_exact(const windows_certificate& cert) const
    {
        windows_certificate::owner match(nullptr, CertFreeCertificateContext);
        for (;;) {
            match.reset(CertFindCertificateInStore(store_.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0, CERT_FIND_EXISTING, cert.get(), match.release()));
            if (!match) {
                if (GetLastError() == CRYPT_E_NOT_FOUND) return match;
                return store_error("CertFindCertificateInStore");
            }
            auto encoded = std::as_bytes(std::span(match->pbCertEncoded, match->cbCertEncoded));
            if (std::ranges::equal(encoded, cert.encoded())) return match;
        }
    }

    store_handle store_;
    std::optional<open_mode> system_mode_;
    std::map<std::uint64_t, certificate> identities_;
    std::uint64_t next_order_ = 0;
};

static result<store_ptr> open_memory(provider_context ctx)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    return std::make_unique<windows_store>(ctx, std::move(store), std::nullopt);
}

store_ptr adopt_system_store(provider_context ctx, store_handle store, open_mode mode)
{
    return std::make_unique<windows_store>(ctx, std::move(store), mode);
}

static result<store_ptr> open_system(provider_context ctx, store_name name, store_location location, open_mode mode)
{
    const wchar_t* native_name = nullptr;
    switch (name) {
    case store_name::my: native_name = L"My"; break;
    case store_name::root: native_name = L"Root"; break;
    case store_name::certificate_authority: native_name = L"CA"; break;
    }
    DWORD flags = CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG;
    flags |= location == store_location::current_user
        ? CERT_SYSTEM_STORE_CURRENT_USER : CERT_SYSTEM_STORE_LOCAL_MACHINE;
    if (mode == open_mode::read_only) flags |= CERT_STORE_READONLY_FLAG;
    store_handle store(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
        0, flags, native_name));
    if (!store) return store_error("CertOpenStore");
    if (!CertControlStore(store.get(), 0, CERT_STORE_CTRL_AUTO_RESYNC, nullptr)) {
        return store_error("CertControlStore");
    }
    return adopt_system_store(ctx, std::move(store), mode);
}

const backend crypt32_backend{encode_pkcs7, load_crypt32, decode_name,
    constraints, usage, purposes, alt_names, subject_id, authority_id, windows_subject, windows_self_sign,
    open_memory, open_system};

}
