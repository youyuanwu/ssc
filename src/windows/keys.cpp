#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <algorithm>
#include <utility>
#endif

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#define WIN32_NO_STATUS
#include <windows.h>
#undef WIN32_NO_STATUS
#include <ntstatus.h>
#include <bcrypt.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

namespace ssc::crypto::detail {

using bcrypt_key = std::unique_ptr<void, decltype(&BCryptDestroyKey)>;

static std::unexpected<error> key_failure(std::string_view operation, NTSTATUS status)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::bcrypt,
        static_cast<ULONG>(status)});
}

static std::unexpected<error> crypt_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::crypt32, GetLastError()});
}

result<std::string> cng_encode_pem(byte_view input, const char* label)
{
    auto data = reinterpret_cast<const BYTE*>(input.data());
    auto size = static_cast<DWORD>(input.size());
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR;
    DWORD length = 0;
    if (!CryptBinaryToStringA(data, size, flags, nullptr, &length)) return crypt_failure("CryptBinaryToStringA");
    std::string pem = std::string("-----BEGIN ") + label + "-----\n";
    auto offset = pem.size();
    pem.resize(offset + length);
    if (!CryptBinaryToStringA(data, size, flags, pem.data() + offset, &length)) {
        return crypt_failure("CryptBinaryToStringA");
    }
    pem.resize(offset + length);
    pem += "-----END ";
    pem += label;
    pem += "-----";
    return pem;
}

static result<bytes> encode_object(LPCSTR type, const void* object)
{
    DWORD size = 0;
    if (!CryptEncodeObject(X509_ASN_ENCODING, type, object, nullptr, &size)) return crypt_failure("CryptEncodeObject");
    bytes der(size);
    if (!CryptEncodeObject(X509_ASN_ENCODING, type, object, reinterpret_cast<BYTE*>(der.data()), &size)) {
        return crypt_failure("CryptEncodeObject");
    }
    der.resize(size);
    return der;
}

struct cng_private_key final : private_key_impl {
    cng_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, bcrypt_key handle)
        : private_key_impl(ctx, scheme, bits), key(std::move(handle)) {}

    result<bytes> export_spki() const override
    {
        char rsa[] = szOID_RSA_RSA;
        char ec[] = szOID_ECC_PUBLIC_KEY;
        DWORD size = 0;
        auto read = [&](CERT_PUBLIC_KEY_INFO* info) {
            return CryptExportPublicKeyInfoFromBCryptKeyHandle(key.get(), X509_ASN_ENCODING,
                scheme == signature_scheme::rsa_pss_sha256 ? rsa : ec, 0, nullptr, info, &size);
        };
        if (!read(nullptr)) return crypt_failure("CryptExportPublicKeyInfoFromBCryptKeyHandle");
        bytes buffer(size);
        auto info = reinterpret_cast<CERT_PUBLIC_KEY_INFO*>(buffer.data());
        if (!read(info)) return crypt_failure("CryptExportPublicKeyInfoFromBCryptKeyHandle");
        return encode_object(X509_PUBLIC_KEY_INFO, info);
    }

    result<bool> matches(byte_view spki) const override;

    result<bytes> sign_hash(byte_view digest) const override
    {
        const bool rsa = scheme == signature_scheme::rsa_pss_sha256;
        BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
        bytes signature(rsa ? bits / 8 : 64);
        ULONG size = 0;
        auto status = BCryptSignHash(key.get(), rsa ? &pss : nullptr,
            reinterpret_cast<PUCHAR>(const_cast<std::byte*>(digest.data())), static_cast<ULONG>(digest.size()),
            reinterpret_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), &size,
            rsa ? BCRYPT_PAD_PSS : 0);
        if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptSignHash", status);
        if (size != signature.size()) return std::unexpected(error{ssc::errc::provider_failure, "BCryptSignHash size"});
        if (rsa) return signature;

        // BCrypt emits big-endian r || s; Crypt32 encodes little-endian unsigned blobs.
        std::ranges::reverse(signature);
        auto data = reinterpret_cast<BYTE*>(signature.data());
        CERT_ECC_SIGNATURE pair{{32, data + 32}, {32, data}};
        return encode_object(X509_ECC_SIGNATURE, &pair);
    }

    bcrypt_key key;
};

result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits)
{
    BCRYPT_KEY_HANDLE handle = nullptr;
    auto algorithm = scheme == signature_scheme::rsa_pss_sha256 ? BCRYPT_RSA_ALG_HANDLE : BCRYPT_ECDSA_P256_ALG_HANDLE;
    auto status = BCryptGenerateKeyPair(algorithm, &handle, bits, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptGenerateKeyPair", status);
    bcrypt_key key(handle, BCryptDestroyKey);
    status = BCryptFinalizeKeyPair(key.get(), 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptFinalizeKeyPair", status);
    return std::make_shared<cng_private_key>(ctx, scheme, bits, std::move(key));
}

static result<bcrypt_key> import_public_key(signature_scheme scheme, byte_view spki)
{
    CERT_PUBLIC_KEY_INFO* info = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, reinterpret_cast<const BYTE*>(spki.data()),
        static_cast<DWORD>(spki.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &info, &size)) {
        return crypt_failure("CryptDecodeObjectEx(X509_PUBLIC_KEY_INFO)");
    }
    std::unique_ptr<CERT_PUBLIC_KEY_INFO, decltype(&LocalFree)> owner(info, LocalFree);
    const bool rsa = scheme == signature_scheme::rsa_pss_sha256;
    if (!rsa) {
        const auto& params = info->Algorithm.Parameters;
        LPSTR* curve = nullptr;
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_OBJECT_IDENTIFIER, params.pbData, params.cbData,
            CRYPT_DECODE_ALLOC_FLAG, nullptr, &curve, &size)) return crypt_failure("CryptDecodeObjectEx(EC curve)");
        std::unique_ptr<LPSTR, decltype(&LocalFree)> curve_owner(curve, LocalFree);
        if (std::string_view(*curve) != szOID_ECC_CURVE_P256) {
            return std::unexpected(error{key_errc::incompatible_key, "ECDSA P-256"});
        }
    }
    BCRYPT_KEY_HANDLE handle = nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, info, CRYPT_OID_INFO_PUBKEY_SIGN_KEY_FLAG, nullptr, &handle)) {
        return crypt_failure("CryptImportPublicKeyInfoEx2");
    }
    return bcrypt_key(handle, BCryptDestroyKey);
}

static result<bytes> public_blob(BCRYPT_KEY_HANDLE key, LPCWSTR type)
{
    ULONG size = 0;
    auto status = BCryptExportKey(key, nullptr, type, nullptr, 0, &size, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);
    bytes blob(size);
    status = BCryptExportKey(key, nullptr, type, reinterpret_cast<PUCHAR>(blob.data()), size, &size, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);
    blob.resize(size);
    return blob;
}

result<bool> cng_private_key::matches(byte_view spki) const
{
    auto other = import_public_key(scheme, spki);
    // Another named EC curve is a parameter mismatch, not a provider failure.
    if (!other && other.error().code == key_errc::incompatible_key) return false;
    if (!other) return std::unexpected(other.error());
    auto type = scheme == signature_scheme::rsa_pss_sha256 ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB;
    auto expected = public_blob(key.get(), type);
    if (!expected) return std::unexpected(expected.error());
    auto actual = public_blob(other->get(), type);
    if (!actual) return std::unexpected(actual.error());
    return *actual == *expected;
}

result<bool> cng_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature)
{
    auto key = import_public_key(scheme, spki);
    if (!key) return std::unexpected(key.error());
    const bool rsa = scheme == signature_scheme::rsa_pss_sha256;
    BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
    auto status = BCryptVerifySignature(key->get(), rsa ? &pss : nullptr,
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(digest.data())), static_cast<ULONG>(digest.size()),
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(signature.data())), static_cast<ULONG>(signature.size()),
        rsa ? BCRYPT_PAD_PSS : 0);
    if (status == STATUS_INVALID_SIGNATURE) return false;
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptVerifySignature", status);
    return true;
}

}
