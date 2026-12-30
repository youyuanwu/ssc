#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <algorithm>
#include <cstring>
#include <type_traits>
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

result<void> cng_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size)
{
    DWORD count = static_cast<DWORD>(output.size());
    if (!CryptStringToBinaryA(text.data(), static_cast<DWORD>(text.size()),
        CRYPT_STRING_BASE64 | CRYPT_STRING_STRICT, reinterpret_cast<BYTE*>(output.data()),
        &count, nullptr, nullptr)) return crypt_failure("CryptStringToBinaryA");
    if (count != size) return std::unexpected(error{ssc::errc::provider_failure, "CryptStringToBinaryA size"});
    return {};
}

result<void> cng_encode_base64_lines(byte_view input, std::span<char> output)
{
    constexpr DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCR;
    DWORD length = static_cast<DWORD>(output.size());
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size()),
        flags, output.data(), &length)) {
        return crypt_failure("CryptBinaryToStringA");
    }
    if (length + 1 != output.size()) return std::unexpected(error{ssc::errc::provider_failure, "CryptBinaryToStringA size"});
    return {};
}

template<class Buffer = bytes>
static result<Buffer> encode_object(LPCSTR type, const void* object)
{
    DWORD size = 0;
    if (!CryptEncodeObject(X509_ASN_ENCODING, type, object, nullptr, &size)) return crypt_failure("CryptEncodeObject");
    Buffer der(size);
    std::span<std::byte> output;
    if constexpr (std::is_same_v<Buffer, secure_buffer>) output = der.bytes();
    else output = der;
    if (!CryptEncodeObject(X509_ASN_ENCODING, type, object, reinterpret_cast<BYTE*>(output.data()), &size)) {
        return crypt_failure("CryptEncodeObject");
    }
    der.resize(size);
    return der;
}

struct cng_private_key final : private_key_impl {
    cng_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy, bcrypt_key handle)
        : private_key_impl(ctx, scheme, bits, policy), key(std::move(handle)) {}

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

    result<secure_buffer> export_pkcs8() const override
    {
        const bool rsa = scheme == signature_scheme::rsa_pss_sha256;
        auto type = rsa ? BCRYPT_RSAFULLPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
        ULONG size = 0;
        auto status = BCryptExportKey(key.get(), nullptr, type, nullptr, 0, &size, 0);
        if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);
        secure_buffer blob(size);
        auto data = reinterpret_cast<PUCHAR>(blob.bytes().data());
        status = BCryptExportKey(key.get(), nullptr, type, data, size, &size, 0);
        if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);

        char rsa_oid[] = szOID_RSA_RSA;
        char ec_oid[] = szOID_ECC_PUBLIC_KEY;
        CRYPT_PRIVATE_KEY_INFO info{};
        info.Algorithm.pszObjId = rsa ? rsa_oid : ec_oid;
        bytes parameters{std::byte{5}, std::byte{0}};
        auto encode_inner = [&]() -> result<secure_buffer> {
            if (rsa) return encode_object<secure_buffer>(CNG_RSA_PRIVATE_KEY_BLOB, data);
            if (size != sizeof(BCRYPT_ECCKEY_BLOB) + 96) {
                return std::unexpected(error{ssc::errc::provider_failure, "P-256 private blob size"});
            }
            char curve[] = szOID_ECC_CURVE_P256;
            LPSTR name = curve;
            auto oid = encode_object(X509_OBJECT_IDENTIFIER, &name);
            if (!oid) return std::unexpected(oid.error());
            parameters = std::move(*oid);
            auto xy = data + sizeof(BCRYPT_ECCKEY_BLOB);
            BYTE point[65]{4};
            std::memcpy(point + 1, xy, 64);
            CRYPT_ECC_PRIVATE_KEY_INFO ec{1, {32, xy + 64}, nullptr, {65, point, 0}};
            return encode_object<secure_buffer>(X509_ECC_PRIVATE_KEY, &ec);
        };
        auto inner = encode_inner();
        if (!inner) return std::unexpected(inner.error());
        info.Algorithm.Parameters = {static_cast<DWORD>(parameters.size()), reinterpret_cast<BYTE*>(parameters.data())};
        info.PrivateKey = {static_cast<DWORD>(inner->bytes().size()), reinterpret_cast<BYTE*>(inner->bytes().data())};
        return encode_object<secure_buffer>(PKCS_PRIVATE_KEY_INFO, &info);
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

result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy)
{
    BCRYPT_KEY_HANDLE handle = nullptr;
    auto algorithm = scheme == signature_scheme::rsa_pss_sha256 ? BCRYPT_RSA_ALG_HANDLE : BCRYPT_ECDSA_P256_ALG_HANDLE;
    auto status = BCryptGenerateKeyPair(algorithm, &handle, bits, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptGenerateKeyPair", status);
    bcrypt_key key(handle, BCryptDestroyKey);
    status = BCryptFinalizeKeyPair(key.get(), 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptFinalizeKeyPair", status);
    return std::make_shared<cng_private_key>(ctx, scheme, bits, policy, std::move(key));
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

static result<secure_buffer> decode_key_object(LPCSTR type, byte_view encoded, std::string_view operation)
{
    DWORD size = 0;
    auto decode = [&](void* output) {
        return CryptDecodeObjectEx(X509_ASN_ENCODING, type, reinterpret_cast<const BYTE*>(encoded.data()),
            static_cast<DWORD>(encoded.size()), CRYPT_DECODE_NOCOPY_FLAG, nullptr, output, &size);
    };
    if (!decode(nullptr)) return std::unexpected(error{key_errc::invalid_key_encoding, operation,
        error_source::crypt32, GetLastError()});
    secure_buffer storage(size);
    if (!decode(storage.bytes().data())) return std::unexpected(error{key_errc::invalid_key_encoding, operation,
        error_source::crypt32, GetLastError()});
    return storage;
}

result<key_ptr> import_cng_key(provider_context ctx, const key_input& input, key_export_policy policy)
{
    const bool rsa = input.scheme == signature_scheme::rsa_pss_sha256;
    // NOCOPY can return views into the DER or the decoded structure. Retain both until import completes.
    byte_view inner = input.encoded;
    secure_buffer wrapper;
    if (input.format == private_key_format::pkcs8) {
        auto decoded = decode_key_object(PKCS_PRIVATE_KEY_INFO, inner, "CryptDecodeObjectEx(PKCS#8)");
        if (!decoded) return std::unexpected(decoded.error());
        wrapper = std::move(*decoded);
        auto info = reinterpret_cast<const CRYPT_PRIVATE_KEY_INFO*>(wrapper.bytes().data());
        inner = std::as_bytes(std::span(info->PrivateKey.pbData, info->PrivateKey.cbData));
    }
    secure_buffer blob;
    secure_buffer ec_storage;
    byte_view point;
    if (rsa) {
        auto decoded = decode_key_object(CNG_RSA_PRIVATE_KEY_BLOB, inner, "CryptDecodeObjectEx(PKCS#1)");
        if (!decoded) return std::unexpected(decoded.error());
        blob = std::move(*decoded);
    } else {
        auto decoded = decode_key_object(X509_ECC_PRIVATE_KEY, inner, "CryptDecodeObjectEx(SEC1)");
        if (!decoded) return std::unexpected(decoded.error());
        ec_storage = std::move(*decoded);
        auto ec = reinterpret_cast<const CRYPT_ECC_PRIVATE_KEY_INFO*>(ec_storage.bytes().data());
        if (ec->PrivateKey.cbData != 32) return std::unexpected(error{key_errc::invalid_key_encoding, "SEC1 scalar"});
        if (ec->PublicKey.cbData) {
            if (ec->PublicKey.cbData != 65 || ec->PublicKey.cUnusedBits || ec->PublicKey.pbData[0] != 4) {
                return std::unexpected(error{key_errc::invalid_key_encoding, "SEC1 public point"});
            }
            point = std::as_bytes(std::span(ec->PublicKey.pbData + 1, 64));
        }
        // Zero coordinates ask BCrypt to derive the public point from the scalar.
        BCRYPT_ECCKEY_BLOB header{BCRYPT_ECDSA_PRIVATE_P256_MAGIC, 32};
        blob.resize(sizeof(header) + 96);
        std::memcpy(blob.bytes().data(), &header, sizeof(header));
        std::memcpy(blob.bytes().last(32).data(), ec->PrivateKey.pbData, 32);
    }
    BCRYPT_KEY_HANDLE handle = nullptr;
    auto status = BCryptImportKeyPair(rsa ? BCRYPT_RSA_ALG_HANDLE : BCRYPT_ECDSA_P256_ALG_HANDLE, nullptr,
        rsa ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB, &handle,
        reinterpret_cast<PUCHAR>(blob.bytes().data()), static_cast<ULONG>(blob.bytes().size()), 0);
    if (!BCRYPT_SUCCESS(status)) {
        return std::unexpected(error{key_errc::invalid_key_encoding, "BCryptImportKeyPair",
            error_source::bcrypt, static_cast<ULONG>(status)});
    }
    bcrypt_key key(handle, BCryptDestroyKey);
    if (!point.empty()) {
        auto pub = public_blob(key.get(), BCRYPT_ECCPUBLIC_BLOB);
        if (!pub) return std::unexpected(pub.error());
        if (pub->size() != sizeof(BCRYPT_ECCKEY_BLOB) + 64 ||
            !std::ranges::equal(byte_view(*pub).last(64), point)) {
            return std::unexpected(error{key_errc::invalid_key_encoding, "SEC1 public point"});
        }
    }
    return std::make_shared<cng_private_key>(ctx, input.scheme, input.bits, policy, std::move(key));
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
