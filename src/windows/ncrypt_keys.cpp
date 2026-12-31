module ssc.crypto.windows;
import std;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::crypto::detail {

std::unexpected<error> ncrypt_failure(std::string_view operation, SECURITY_STATUS status) noexcept
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::ncrypt,
        static_cast<DWORD>(status)});
}

result<bytes> export_ncrypt_spki(NCRYPT_KEY_HANDLE key, signature_scheme scheme)
{
    return export_public_info(scheme, "CryptExportPublicKeyInfoEx",
        [&](LPSTR oid, CERT_PUBLIC_KEY_INFO* info, DWORD* size) {
            return CryptExportPublicKeyInfoEx(key, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING,
                oid, 0, nullptr, info, size);
        });
}

struct ncrypt_private_key final : private_key_impl {
    ncrypt_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, byte_view spki)
        : private_key_impl(ctx, scheme, bits, key_export_policy::non_exportable), spki(spki.begin(), spki.end()) {}

    ~ncrypt_private_key() override
    {
        if (owned) NCryptFreeObject(key);
    }
    ncrypt_private_key(const ncrypt_private_key&) = delete;
    ncrypt_private_key& operator=(const ncrypt_private_key&) = delete;

    result<bytes> export_spki() const override
    {
        if (!spki.empty()) return spki;
        return export_ncrypt_spki(key, scheme);
    }
    result<secure_buffer> export_pkcs8() const override
    {
        return std::unexpected(error{key_errc::key_not_exportable, "NCrypt private key"});
    }
    result<secure_buffer> export_encrypted_pkcs8(byte_view, int) const override
    {
        return std::unexpected(error{key_errc::key_not_exportable, "NCrypt private key"});
    }
    result<void> load_public_blob() const;
    result<bool> matches(byte_view encoded) const override
    {
        if (auto loaded = load_public_blob(); !loaded) return std::unexpected(loaded.error());
        return matches_public_blob(scheme, public_blob, encoded);
    }
    result<bytes> sign_hash(signature_scheme requested, byte_view digest) const override
    {
        const bool rsa = rsa_scheme(requested);
        signature_padding padding(requested);
        bytes signature(rsa ? bits / 8 : 64);
        DWORD size = 0;
        auto status = NCryptSignHash(key, padding.info(),
            reinterpret_cast<PBYTE>(const_cast<std::byte*>(digest.data())), static_cast<DWORD>(digest.size()),
            reinterpret_cast<PBYTE>(signature.data()), static_cast<DWORD>(signature.size()), &size,
            NCRYPT_SILENT_FLAG | padding.flags);
        if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptSignHash", status);
        if (size != signature.size()) return std::unexpected(error{ssc::errc::provider_failure, "NCryptSignHash size"});
        if (rsa) return signature;
        return encode_ec_signature(signature);
    }

    result<secure_buffer> unwrap_oaep_sha256(byte_view encrypted) const override
    {
        BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
        secure_buffer secret(bits / 8);
        DWORD size = 0;
        auto status = NCryptDecrypt(key, reinterpret_cast<PBYTE>(const_cast<std::byte*>(encrypted.data())),
            static_cast<DWORD>(encrypted.size()), &padding, reinterpret_cast<PBYTE>(secret.bytes().data()),
            static_cast<DWORD>(secret.bytes().size()), &size, NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG);
        // The Software KSP also returns NTE_INVALID_PARAMETER for a wrong
        // recipient key with a correctly sized encrypted key.
        if (status != ERROR_SUCCESS && status != NTE_BAD_DATA && status != NTE_BAD_LEN &&
            status != NTE_INVALID_PARAMETER) {
            return ncrypt_failure("NCryptDecrypt(RSA-OAEP)", status);
        }
        if (status != ERROR_SUCCESS || size != 32) {
            return std::unexpected(error{key_errc::key_decryption_failed, "RSA-OAEP"});
        }
        secret.resize(size);
        return secret;
    }

    NCRYPT_KEY_HANDLE key = 0;
    BOOL owned = false;
    std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner{nullptr, CertFreeCertificateContext};
    bytes spki;
    mutable std::mutex blob_mutex;
    mutable bytes public_blob;
};

result<DWORD> ncrypt_dword(NCRYPT_HANDLE handle, LPCWSTR property, std::string_view operation)
{
    DWORD value = 0, size = 0;
    auto status = NCryptGetProperty(handle, property, reinterpret_cast<PBYTE>(&value), sizeof(value), &size, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure(operation, status);
    if (size != sizeof(value)) return std::unexpected(error{ssc::errc::provider_failure, operation});
    return value;
}

static result<std::wstring> object_name(NCRYPT_HANDLE handle)
{
    constexpr auto operation = "NCryptGetProperty(Name)";
    wchar_t buffer[max_key_name_bytes + 1]{};
    DWORD size = 0;
    auto status = NCryptGetProperty(handle, NCRYPT_NAME_PROPERTY, reinterpret_cast<PBYTE>(buffer),
        sizeof(buffer), &size, NCRYPT_SILENT_FLAG);
    if (status == NTE_NOT_FOUND || status == NTE_NOT_SUPPORTED) {
        return std::unexpected(error{ssc::errc::not_supported, operation, error_source::ncrypt,
            static_cast<DWORD>(status)});
    }
    if (status == NTE_BUFFER_TOO_SMALL) {
        return std::unexpected(error{ssc::errc::limit_exceeded, operation, error_source::ncrypt,
            static_cast<DWORD>(status)});
    }
    if (status) return ncrypt_failure(operation, status);
    if (!size) return std::unexpected(error{ssc::errc::not_supported, operation});
    if (size > sizeof(buffer) || size % sizeof(wchar_t) || buffer[size / sizeof(wchar_t) - 1]) {
        return std::unexpected(error{ssc::errc::provider_failure, operation});
    }
    std::wstring name(buffer, size / sizeof(wchar_t) - 1);
    if (name.empty() || name.contains(L'\0')) return std::unexpected(error{ssc::errc::not_supported, operation});
    return name;
}

result<ncrypt_key_name> persisted_name(const private_key& key)
{
    auto impl = private_key_impl::retain(key);
    auto native = dynamic_cast<const ncrypt_private_key*>(impl.get());
    constexpr auto operation = "expected a named Software KSP key";
    if (!native) return std::unexpected(error{ssc::errc::not_supported, operation});

    // Read the live handle, not the certificate's potentially stale provider metadata.
    ncrypt_handle provider;
    DWORD size = 0;
    auto status = NCryptGetProperty(native->key, NCRYPT_PROVIDER_HANDLE_PROPERTY,
        reinterpret_cast<PBYTE>(&provider.value), sizeof(provider.value), &size, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptGetProperty(Provider Handle)", status);
    if (size != sizeof(provider.value) || !provider.value) {
        return std::unexpected(error{ssc::errc::provider_failure, "NCrypt provider handle"});
    }
    auto ksp = object_name(provider.value);
    if (!ksp) return std::unexpected(ksp.error());
    if (*ksp != MS_KEY_STORAGE_PROVIDER) return std::unexpected(error{ssc::errc::not_supported, operation});
    auto name = object_name(native->key);
    if (!name) return std::unexpected(name.error());
    auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name->data(), static_cast<int>(name->size()),
        nullptr, 0, nullptr, nullptr);
    if (!length) {
        return std::unexpected(error{ssc::errc::invalid_argument, "NCrypt key name", error_source::win32, GetLastError()});
    }
    if (static_cast<std::size_t>(length) > max_key_name_bytes) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "NCrypt key name"});
    }
    auto type = ncrypt_dword(native->key, NCRYPT_KEY_TYPE_PROPERTY, "NCryptGetProperty(Key Type)");
    if (!type) return std::unexpected(type.error());
    auto location = (*type & NCRYPT_MACHINE_KEY_FLAG) ? key_storage_location::local_machine : key_storage_location::current_user;
    return ncrypt_key_name{std::move(*name), location};
}

result<void> finalize_ncrypt_key(NCRYPT_KEY_HANDLE key)
{
    auto status = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG);
    if (status == NTE_EXISTS) {
        return std::unexpected(error{key_errc::key_already_present, "NCryptFinalizeKey",
            error_source::ncrypt, static_cast<DWORD>(status)});
    }
    if (status) return ncrypt_failure("NCryptFinalizeKey", status);
    return {};
}

result<private_key> adopt_ncrypt_key(provider_context ctx, signature_scheme scheme, unsigned bits,
    ncrypt_handle& handle, bool finalize)
{
    auto signer = std::make_shared<ncrypt_private_key>(ctx, scheme, bits, byte_view{});
    signer->key = std::exchange(handle.value, 0);
    signer->owned = true;
    // Allocate the owner before finalization so publication is the last fallible step.
    if (finalize) {
        if (auto status = finalize_ncrypt_key(signer->key); !status) return std::unexpected(status.error());
    } else if (!rsa_scheme(scheme)) {
        // A generic ECDSA/ECDH key with 256 bits need not be NIST P-256.
        if (auto loaded = signer->load_public_blob(); !loaded) return std::unexpected(loaded.error());
    }
    return private_key_impl::wrap_persisted(signer);
}

result<private_key> acquire_ncrypt_key(provider_context ctx, PCCERT_CONTEXT cert,
    signature_scheme scheme, unsigned bits, byte_view spki, ncrypt_operation operation)
{
    const bool rsa = rsa_scheme(scheme);
    if (rsa ? !supported_rsa_bits(bits) : bits != 256) {
        return std::unexpected(error{key_errc::invalid_key_size, "NCrypt certificate key"});
    }
    auto signer = std::make_shared<ncrypt_private_key>(ctx, scheme, bits, spki);
    DWORD size = sizeof(signer->key);
    // A process-local key can be attached directly without a provider/container name.
    if (!CertGetCertificateContextProperty(cert, CERT_NCRYPT_KEY_HANDLE_PROP_ID, &signer->key, &size)) {
        if (GetLastError() != CRYPT_E_NOT_FOUND) return crypt_failure("CertGetCertificateContextProperty(NCrypt)");
        DWORD spec = 0;
        size = sizeof(spec);
        if (!CertGetCertificateContextProperty(cert, CERT_KEY_SPEC_PROP_ID, &spec, &size)) {
            return crypt_failure("CertGetCertificateContextProperty(key spec)");
        }
        if (spec == AT_KEYEXCHANGE || spec == AT_SIGNATURE) {
            return std::unexpected(error{ssc::errc::not_supported, "legacy CryptoAPI key"});
        }
        constexpr DWORD flags = CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG | CRYPT_ACQUIRE_NO_HEALING;
        if (!CryptAcquireCertificatePrivateKey(cert, flags, nullptr, &signer->key, &spec, &signer->owned)) {
            auto native = GetLastError();
            auto code = native == NTE_BAD_KEYSET || native == NTE_NOT_FOUND || native == CRYPT_E_NOT_FOUND
                ? make_error_code(key_errc::key_not_found) : make_error_code(ssc::errc::provider_failure);
            return std::unexpected(error{code, "CryptAcquireCertificatePrivateKey", error_source::crypt32, native});
        }
    }
    if (!signer->owned) {
        signer->owner.reset(CertDuplicateCertificateContext(cert));
        if (!signer->owner) return crypt_failure("CertDuplicateCertificateContext");
    }
    auto usage = ncrypt_dword(signer->key, NCRYPT_KEY_USAGE_PROPERTY, "NCryptGetProperty(Key Usage)");
    if (!usage) return std::unexpected(usage.error());
    const bool signing = operation == ncrypt_operation::sign;
    if (!(*usage & (signing ? NCRYPT_ALLOW_SIGNING_FLAG : NCRYPT_ALLOW_DECRYPT_FLAG))) {
        return std::unexpected(error{key_errc::incompatible_key, signing ? "NCrypt signing usage" : "NCrypt decrypt usage"});
    }
    // CryptAcquireCertificatePrivateKey skips its comparison for cached handles.
    auto match = signer->matches(spki);
    if (!match) return std::unexpected(match.error());
    if (!*match) return std::unexpected(error{key_errc::key_mismatch, "NCrypt certificate key"});
    return private_key_impl::wrap(signer);
}

result<void> ncrypt_private_key::load_public_blob() const
{
    std::lock_guard lock(blob_mutex);
    if (!public_blob.empty()) return {};
    DWORD size = 0;
    auto type = public_blob_type(scheme);
    auto status = NCryptExportKey(key, 0, type, nullptr, nullptr, 0, &size, NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptExportKey(public)", status);
    if (!size || size > sizeof(BCRYPT_RSAKEY_BLOB) + 2 * (bits / 8)) {
        return std::unexpected(error{ssc::errc::provider_failure, "NCrypt public blob size"});
    }
    bytes public_key_blob(size);
    status = NCryptExportKey(key, 0, type, nullptr, reinterpret_cast<PBYTE>(public_key_blob.data()),
        size, &size, NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptExportKey(public)", status);
    public_key_blob.resize(size);
    // NCrypt can label a signing-enabled P-256 key ECDH. Crypt32 imports the
    // certificate as ECDSA. Normalize only that tag, retaining both coordinates.
    if (!rsa_scheme(scheme)) {
        if (size != sizeof(BCRYPT_ECCKEY_BLOB) + 64) {
            return std::unexpected(error{key_errc::unsupported_curve, "NCrypt P-256 public blob"});
        }
        BCRYPT_ECCKEY_BLOB header{};
        std::memcpy(&header, public_key_blob.data(), sizeof(header));
        if (header.cbKey != 32 ||
            (header.dwMagic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC && header.dwMagic != BCRYPT_ECDH_PUBLIC_P256_MAGIC)) {
            return std::unexpected(error{key_errc::unsupported_curve, "NCrypt P-256 public blob"});
        }
        if (header.dwMagic == BCRYPT_ECDH_PUBLIC_P256_MAGIC) {
            header.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
            std::memcpy(public_key_blob.data(), &header, sizeof(header));
        }
    }
    public_blob = std::move(public_key_blob);
    return {};
}

}
