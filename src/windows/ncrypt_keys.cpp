module;

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wincrypt.h>

module ssc.crypto.windows;
import std;

namespace ssc::crypto::detail {

static std::unexpected<error> ncrypt_failure(std::string_view operation, SECURITY_STATUS status)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::ncrypt,
        static_cast<DWORD>(status)});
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

    result<bytes> export_spki() const override { return spki; }
    result<secure_buffer> export_pkcs8() const override
    {
        return std::unexpected(error{key_errc::key_not_exportable, "NCrypt private key"});
    }
    result<secure_buffer> export_encrypted_pkcs8(byte_view, int) const override
    {
        return std::unexpected(error{key_errc::key_not_exportable, "NCrypt private key"});
    }
    result<bool> matches(byte_view encoded) const override
    {
        return matches_public_blob(scheme, public_key_blob, encoded);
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
    BOOL owned = FALSE;
    std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner{nullptr, CertFreeCertificateContext};
    bytes spki;
    bytes public_key_blob;
};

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
    DWORD usage = 0;
    auto status = NCryptGetProperty(signer->key, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage),
        sizeof(usage), &size, NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptGetProperty(Key Usage)", status);
    if (size != sizeof(usage)) return std::unexpected(error{ssc::errc::provider_failure, "NCrypt key usage size"});
    const bool signing = operation == ncrypt_operation::sign;
    if (!(usage & (signing ? NCRYPT_ALLOW_SIGNING_FLAG : NCRYPT_ALLOW_DECRYPT_FLAG))) {
        return std::unexpected(error{key_errc::incompatible_key, signing ? "NCrypt signing usage" : "NCrypt decrypt usage"});
    }
    // CryptAcquireCertificatePrivateKey skips its comparison for cached handles.
    auto type = public_blob_type(scheme);
    status = NCryptExportKey(signer->key, 0, type, nullptr, nullptr, 0, &size, NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptExportKey(public)", status);
    if (!size || size > sizeof(BCRYPT_RSAKEY_BLOB) + 2 * (bits / 8)) {
        return std::unexpected(error{ssc::errc::provider_failure, "NCrypt public blob size"});
    }
    signer->public_key_blob.resize(size);
    status = NCryptExportKey(signer->key, 0, type, nullptr, reinterpret_cast<PBYTE>(signer->public_key_blob.data()),
        size, &size, NCRYPT_SILENT_FLAG);
    if (status != ERROR_SUCCESS) return ncrypt_failure("NCryptExportKey(public)", status);
    signer->public_key_blob.resize(size);
    // NCrypt can label a signing-enabled P-256 key ECDH. Crypt32 imports the
    // certificate as ECDSA. Normalize only that tag, retaining both coordinates.
    if (!rsa && size == sizeof(BCRYPT_ECCKEY_BLOB) + 64) {
        BCRYPT_ECCKEY_BLOB header{};
        std::memcpy(&header, signer->public_key_blob.data(), sizeof(header));
        if (header.dwMagic == BCRYPT_ECDH_PUBLIC_P256_MAGIC && header.cbKey == 32) {
            header.dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
            std::memcpy(signer->public_key_blob.data(), &header, sizeof(header));
        }
    }
    auto match = signer->matches(spki);
    if (!match) return std::unexpected(match.error());
    if (!*match) return std::unexpected(error{key_errc::key_mismatch, "NCrypt certificate key"});
    return private_key_impl::wrap(signer);
}

}
