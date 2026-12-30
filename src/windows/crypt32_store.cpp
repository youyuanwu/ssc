module;

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

module ssc.x509.backend;
import std;
import :windows_names;
import :windows_certificate;
import ssc.x509.der;

namespace ssc::x509::detail {

using namespace windows;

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

void close_store::operator()(HCERTSTORE store) const noexcept { CertCloseStore(store, 0); }

result<store_ptr> windows_memory(provider_context ctx)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    return std::make_unique<windows_store>(ctx, std::move(store), std::nullopt);
}

store_ptr adopt_system_store(provider_context ctx, store_handle store, open_mode mode)
{
    return std::make_unique<windows_store>(ctx, std::move(store), mode);
}

result<store_ptr> windows_system(provider_context ctx, store_name name, store_location location, open_mode mode)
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

}
