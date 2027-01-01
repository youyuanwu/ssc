module ssc.x509.backend;
import std;
import ssc.native.windows;
import ssc.crypto.windows;
import :windows_names;
import :windows_certificate;
import ssc.x509.der;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

using namespace windows;

static std::unexpected<error> store_error(std::string_view operation, DWORD native = GetLastError())
{
    std::error_code code = errc::provider_failure;
    switch (native) {
    case ERROR_ACCESS_DENIED:
    case static_cast<DWORD>(E_ACCESSDENIED): code = store_errc::access_denied; break;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case static_cast<DWORD>(CRYPT_E_NOT_FOUND): code = store_errc::store_not_found; break;
    case static_cast<DWORD>(CRYPT_E_EXISTS): code = store_errc::already_exists; break;
    }
    return std::unexpected(error{code, operation, error_source::crypt32, native});
}

result<certificate> windows_stage_identity(const certificate& identity, std::wstring& container, bool machine)
{
    // Stage only DER and the durable provider reference. Never modify the source context.
    auto staged = certificate_loader::load(backend::native(identity).context, identity.raw_data());
    if (!staged) return std::unexpected(staged.error());
    std::wstring provider_name(MS_KEY_STORAGE_PROVIDER);
    CRYPT_KEY_PROV_INFO info{};
    info.pwszContainerName = container.data();
    info.pwszProvName = provider_name.data();
    info.dwFlags = machine ? CRYPT_MACHINE_KEYSET : 0;
    // This field is NCryptOpenKey's legacy key spec, not a CERT_KEY_CONTEXT handle tag.
    info.dwKeySpec = 0;
    if (!CertSetCertificateContextProperty(windows_handle(*staged), CERT_KEY_PROV_INFO_PROP_ID, 0, &info)) {
        return store_error("CertSetCertificateContextProperty(Key Provider Info)");
    }
    return staged;
}

struct windows_store final : store_impl {
    windows_store(provider_context ctx, store_handle store, std::optional<store_location> location, open_mode mode)
        : store_impl(ctx), store_(std::move(store)), location_(location), mode_(mode) {}

    result<void> add(const certificate& cert) override
    {
        if (mode_ == open_mode::read_only) {
            return std::unexpected(error{store_errc::read_only, "certificate_store::add"});
        }
        const auto& source = static_cast<const windows_certificate&>(backend::native(cert));
        if (location_) {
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

    result<void> import_identity(const certificate& identity, std::optional<std::string_view> key_name) override
    {
        constexpr auto operation = "certificate_store::import_identity";
        if (!location_) return store_impl::import_identity(identity, key_name);
        if (mode_ == open_mode::read_only) return std::unexpected(error{store_errc::read_only, operation});
        if (backend::native(identity).has_native_key()) {
            return std::unexpected(error{errc::not_supported, "expected an explicitly attached key"});
        }
        auto key = identity.get_private_key();
        if (!key) return std::unexpected(key.error());
        bool machine = *location_ == store_location::local_machine;
        auto scope = machine ? crypto::key_storage_location::local_machine : crypto::key_storage_location::current_user;
        auto container = key_name ? crypto::detail::make_ncrypt_name(scope, *key_name)
                                  : crypto::detail::persisted_name(*key);
        if (!container) return std::unexpected(container.error());
        if (scope != container->location) {
            return std::unexpected(error{errc::invalid_argument, "key and store location mismatch"});
        }

        auto staged = windows_stage_identity(identity, container->name, machine);
        if (!staged) return std::unexpected(staged.error());
        auto native = windows_handle(*staged);
        auto publish = [&]() -> result<void> {
            // Reopen by name and match the SPKI before the single non-replacing store write.
            auto verified = staged->get_private_key();
            if (!verified) return std::unexpected(verified.error());
            if (!CertAddCertificateContextToStore(store_.get(), native, CERT_STORE_ADD_NEW, nullptr)) {
                return store_error("CertAddCertificateContextToStore");
            }
            return {};
        };
        if (!key_name) return publish();

        crypto::detail::ncrypt_handle imported;
        auto created = crypto::detail::import_persisted_ncrypt_key(*key, *container, imported);
        if (!created) return created;
        result<void> installed;
        try {
            installed = publish();
        } catch (const std::bad_alloc&) {
            installed = std::unexpected(error{std::make_error_code(std::errc::not_enough_memory), operation});
        }
        if (!installed) {
            // Keep rollback allocation-free even if verifying the association ran out of memory.
            auto rollback = crypto::detail::delete_ncrypt_handle(imported);
            if (!rollback) {
                auto failure = rollback.error();
                failure.code = store_errc::key_rollback_failed;
                return std::unexpected(failure);
            }
        }
        return installed;
    }

    result<void> remove(const certificate& cert) override
    {
        if (mode_ == open_mode::read_only) {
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
            if (location_) {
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
            if (location_) entries.push_back(std::move(cert));
            else ordered.emplace_back(info.order, std::move(cert));
        }
        if (location_) return {};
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
    std::optional<store_location> location_;
    open_mode mode_;
    std::map<std::uint64_t, certificate> identities_;
    std::uint64_t next_order_ = 0;
};

void close_store::operator()(HCERTSTORE store) const noexcept { CertCloseStore(store, 0); }

result<store_ptr> windows_memory(provider_context ctx)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    return std::make_unique<windows_store>(ctx, std::move(store), std::nullopt, open_mode::read_write);
}

store_ptr adopt_system_store(provider_context ctx, store_handle store, store_location location, open_mode mode)
{
    return std::make_unique<windows_store>(ctx, std::move(store), location, mode);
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
    return adopt_system_store(ctx, std::move(store), location, mode);
}

}
