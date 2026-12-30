module ssc.x509.pkcs12;
import std;
import ssc.native.windows;
import ssc.crypto.keys;
import ssc.crypto.windows;
import ssc.x509.backend;

using namespace ssc::native::windows;

namespace ssc::x509::pkcs12 {

static std::unexpected<error> failure(std::string_view operation, DWORD code = GetLastError())
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::crypt32, code});
}

static result<secure_buffer> wide_password(std::string_view password)
{
    secure_buffer wide((password.size() + 1) * sizeof(wchar_t));
    if (!password.empty() && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, password.data(),
        static_cast<int>(password.size()), reinterpret_cast<wchar_t*>(wide.bytes().data()),
        static_cast<int>(password.size()))) {
        return std::unexpected(error{errc::invalid_argument, "PKCS#12 password UTF-8", error_source::win32, GetLastError()});
    }
    return wide;
}

result<void> windows_verify_mac(byte_view input, std::string_view password)
{
    auto wide = wide_password(password);
    if (!wide) return std::unexpected(wide.error());
    CRYPT_DATA_BLOB blob{static_cast<DWORD>(input.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(input.data()))};
    if (!PFXVerifyPassword(&blob, reinterpret_cast<LPCWSTR>(wide->bytes().data()), 0)) {
        auto status = GetLastError();
        if (status == ERROR_INVALID_PASSWORD) return integrity_failed();
        return failure("PFXVerifyPassword", status);
    }
    return {};
}

struct handle {
    handle() = default;
    handle(const handle&) = delete;
    handle& operator=(const handle&) = delete;
    NCRYPT_HANDLE value = 0;
    ~handle() { if (value) NCryptFreeObject(value); }
};

static result<void> attach(PCCERT_CONTEXT cert, const crypto::private_key& key)
{
    using crypto::detail::ncrypt_failure;
    // The PFX writer requires an NCrypt association, not a BCrypt handle.
    // Import only an explicitly exportable key, without a container name.
    auto pkcs8 = key.export_unencrypted_pkcs8();
    if (!pkcs8) return std::unexpected(pkcs8.error());
    handle provider, imported;
    auto status = NCryptOpenStorageProvider(&provider.value, MS_KEY_STORAGE_PROVIDER, 0);
    if (status) return ncrypt_failure("NCryptOpenStorageProvider", status);
    status = NCryptImportKey(provider.value, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr, &imported.value,
        reinterpret_cast<PBYTE>(pkcs8->bytes().data()), static_cast<DWORD>(pkcs8->bytes().size()),
        NCRYPT_DO_NOT_FINALIZE_FLAG | NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptImportKey", status);
    if (crypto::detail::private_key_impl::retain(key)->scheme == crypto::signature_scheme::ecdsa_p256_sha256) {
        // An unrestricted P-256 import also advertises key agreement in the exported PKCS#8.
        DWORD usage = NCRYPT_ALLOW_SIGNING_FLAG;
        status = NCryptSetProperty(imported.value, NCRYPT_KEY_USAGE_PROPERTY,
            reinterpret_cast<PBYTE>(&usage), sizeof(usage), NCRYPT_SILENT_FLAG);
        if (status) return ncrypt_failure("NCryptSetProperty(Key Usage)", status);
    }
    DWORD policy = NCRYPT_ALLOW_EXPORT_FLAG;
    status = NCryptSetProperty(imported.value, NCRYPT_EXPORT_POLICY_PROPERTY,
        reinterpret_cast<PBYTE>(&policy), sizeof(policy), NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptSetProperty(Export Policy)", status);
    status = NCryptFinalizeKey(imported.value, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptFinalizeKey", status);
    CERT_KEY_CONTEXT context{};
    context.cbSize = sizeof(context);
    context.hNCryptKey = imported.value;
    context.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
    if (!CertSetCertificateContextProperty(cert, CERT_KEY_CONTEXT_PROP_ID, 0, &context)) {
        return failure("CertSetCertificateContextProperty");
    }
    imported.value = 0; // Owned by the temporary certificate context.
    return {};
}

result<secure_buffer> windows_export(const certificate& identity, const crypto::private_key& key,
    std::span<const certificate> extra, std::string_view password)
{
    auto wide = wide_password(password);
    if (!wide) return std::unexpected(wide.error());
    detail::store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) return failure("CertOpenStore");
    auto add = [&](const certificate& cert, PCCERT_CONTEXT* entry) {
        auto der = cert.raw_data();
        return CertAddEncodedCertificateToStore(store.get(), X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
            static_cast<DWORD>(der.size()), CERT_STORE_ADD_ALWAYS, entry);
    };
    PCCERT_CONTEXT entry = nullptr;
    if (!add(identity, &entry)) return failure("CertAddEncodedCertificateToStore");
    std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner(entry, CertFreeCertificateContext);
    if (auto status = attach(entry, key); !status) return std::unexpected(status.error());
    for (const auto& cert : extra) {
        if (!add(cert, nullptr)) return failure("CertAddEncodedCertificateToStore");
    }
    auto algorithm = std::to_array(PKCS12_PBES2_ALG_AES256_SHA256);
    PKCS12_PBES2_EXPORT_PARAMS options{sizeof(options), nullptr, algorithm.data()};
    CRYPT_DATA_BLOB blob{};
    auto write = [&] {
        return PFXExportCertStoreEx(store.get(), &blob, reinterpret_cast<LPCWSTR>(wide->bytes().data()), &options,
            EXPORT_PRIVATE_KEYS | REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY | PKCS12_EXPORT_SILENT |
            PKCS12_EXPORT_PBES2_PARAMS | PKCS12_ENCRYPT_CERTIFICATES);
    };
    if (!write()) return failure("PFXExportCertStoreEx(size)");
    if (blob.cbData > pkcs12_loader_limits{}.max_input_bytes) return limit("PKCS#12 output");
    secure_buffer output(blob.cbData);
    blob.pbData = reinterpret_cast<BYTE*>(output.bytes().data());
    if (!write()) return failure("PFXExportCertStoreEx");
    output.resize(blob.cbData);
    return output;
}

}
