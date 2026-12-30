#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <algorithm>
#include <array>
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
#include <ncrypt.h>
#include <wincrypt.h>

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

#include "ncrypt_key.hpp"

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

static result<bcrypt_key> derive_aes_key(byte_view password, byte_view salt, int iterations)
{
    secure_buffer secret(32);
    auto data = reinterpret_cast<PUCHAR>(secret.bytes().data());
    BYTE empty = 0;
    auto pwd = password.empty() ? &empty : reinterpret_cast<PUCHAR>(const_cast<std::byte*>(password.data()));
    auto status = BCryptDeriveKeyPBKDF2(BCRYPT_HMAC_SHA256_ALG_HANDLE, pwd, static_cast<ULONG>(password.size()),
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(salt.data())), static_cast<ULONG>(salt.size()),
        static_cast<ULONGLONG>(iterations), data, 32, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptDeriveKeyPBKDF2", status);
    BCRYPT_KEY_HANDLE handle = nullptr;
    status = BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &handle, nullptr, 0, data, 32, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptGenerateSymmetricKey", status);
    return bcrypt_key(handle, BCryptDestroyKey);
}

result<secure_buffer> decrypt_cng_key(byte_view password, const encrypted_key_input& input)
{
    auto key = derive_aes_key(password, input.salt, input.iterations);
    if (!key) return std::unexpected(key.error());
    BYTE iv[16];
    std::memcpy(iv, input.iv.data(), sizeof(iv));
    const auto size = static_cast<ULONG>(input.ciphertext.size());
    secure_buffer plain(size);
    ULONG written = 0;
    auto status = BCryptDecrypt(key->get(), reinterpret_cast<PUCHAR>(const_cast<std::byte*>(input.ciphertext.data())),
        size, nullptr, iv, sizeof(iv), reinterpret_cast<PUCHAR>(plain.bytes().data()), size, &written, BCRYPT_BLOCK_PADDING);
    if (status == STATUS_UNSUCCESSFUL || status == STATUS_DATA_ERROR) return decryption_failed();
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptDecrypt", status);
    plain.resize(written);
    return plain;
}

static CRYPT_DATA_BLOB blob(std::span<std::byte> data)
{
    return {static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(data.data())};
}

static result<bytes> sequence(std::span<CRYPT_DER_BLOB> fields)
{
    CRYPT_SEQUENCE_OF_ANY value{static_cast<DWORD>(fields.size()), fields.data()};
    return encode_object(X509_SEQUENCE_OF_ANY, &value);
}

static result<secure_buffer> encode_encrypted_key(CRYPT_DATA_BLOB salt, int iterations, CRYPT_DATA_BLOB iv,
    CRYPT_DATA_BLOB ciphertext)
{
    auto salt_der = encode_object(X509_OCTET_STRING, &salt);
    if (!salt_der) return std::unexpected(salt_der.error());
    auto count = encode_object(X509_INTEGER, &iterations);
    if (!count) return std::unexpected(count.error());
    char sha256[] = PKCS12_PBKDF2_ID_HMAC_SHA256;
    BYTE null_der[]{5, 0};
    CRYPT_ALGORITHM_IDENTIFIER prf{sha256, {2, null_der}};
    auto prf_der = encode_object(X509_ALGORITHM_IDENTIFIER, &prf);
    if (!prf_der) return std::unexpected(prf_der.error());
    CRYPT_DER_BLOB fields[]{blob(*salt_der), blob(*count), blob(*prf_der)};
    auto params = sequence(fields);
    if (!params) return std::unexpected(params.error());
    char pbkdf2[] = szOID_PKCS_5_PBKDF2;
    CRYPT_ALGORITHM_IDENTIFIER kdf{pbkdf2, blob(*params)};
    auto kdf_der = encode_object(X509_ALGORITHM_IDENTIFIER, &kdf);
    if (!kdf_der) return std::unexpected(kdf_der.error());
    auto iv_der = encode_object(X509_OCTET_STRING, &iv);
    if (!iv_der) return std::unexpected(iv_der.error());
    char aes[] = szOID_NIST_AES256_CBC;
    CRYPT_ALGORITHM_IDENTIFIER cipher{aes, blob(*iv_der)};
    auto cipher_der = encode_object(X509_ALGORITHM_IDENTIFIER, &cipher);
    if (!cipher_der) return std::unexpected(cipher_der.error());
    CRYPT_DER_BLOB algorithms[]{blob(*kdf_der), blob(*cipher_der)};
    auto pbes2_params = sequence(algorithms);
    if (!pbes2_params) return std::unexpected(pbes2_params.error());
    char pbes2[] = szOID_PKCS_5_PBES2;
    CRYPT_ENCRYPTED_PRIVATE_KEY_INFO info{{pbes2, blob(*pbes2_params)}, ciphertext};
    return encode_object<secure_buffer>(PKCS_ENCRYPTED_PRIVATE_KEY_INFO, &info);
}

struct signature_padding {
    static_assert(BCRYPT_PAD_PSS == NCRYPT_PAD_PSS_FLAG && BCRYPT_PAD_PKCS1 == NCRYPT_PAD_PKCS1_FLAG);
    BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM, 32};
    BCRYPT_PKCS1_PADDING_INFO pkcs1{BCRYPT_SHA256_ALGORITHM};
    DWORD flags = 0;

    explicit signature_padding(signature_scheme scheme)
    {
        if (scheme == signature_scheme::rsa_pss_sha256) flags = BCRYPT_PAD_PSS;
        if (scheme == signature_scheme::rsa_pkcs1_sha256) flags = BCRYPT_PAD_PKCS1;
    }

    void* info()
    {
        if (flags == BCRYPT_PAD_PSS) return &pss;
        if (flags == BCRYPT_PAD_PKCS1) return &pkcs1;
        return nullptr;
    }
};

static result<bytes> encode_ec_signature(bytes& signature)
{
    // CNG emits big-endian r || s; Crypt32 encodes little-endian unsigned blobs.
    std::ranges::reverse(signature);
    auto data = reinterpret_cast<BYTE*>(signature.data());
    CERT_ECC_SIGNATURE pair{{32, data + 32}, {32, data}};
    return encode_object(X509_ECC_SIGNATURE, &pair);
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
                rsa_scheme(scheme) ? rsa : ec, 0, nullptr, info, &size);
        };
        if (!read(nullptr)) return crypt_failure("CryptExportPublicKeyInfoFromBCryptKeyHandle");
        bytes buffer(size);
        auto info = reinterpret_cast<CERT_PUBLIC_KEY_INFO*>(buffer.data());
        if (!read(info)) return crypt_failure("CryptExportPublicKeyInfoFromBCryptKeyHandle");
        return encode_object(X509_PUBLIC_KEY_INFO, info);
    }

    result<secure_buffer> export_pkcs8() const override
    {
        const bool rsa = rsa_scheme(scheme);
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

    result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const override
    {
        std::array<std::byte, 32> random_bytes;
        auto filled = random::fill(random_bytes);
        if (!filled) return std::unexpected(filled.error());
        auto salt = std::span(random_bytes).first<16>();
        auto iv = std::span(random_bytes).last<16>();
        auto aes = derive_aes_key(password, salt, iterations);
        if (!aes) return std::unexpected(aes.error());
        auto plain = export_pkcs8();
        if (!plain) return std::unexpected(plain.error());
        BYTE working_iv[16];
        std::memcpy(working_iv, iv.data(), sizeof(working_iv));
        bytes ciphertext(plain->bytes().size() + 16);
        ULONG written = 0;
        auto status = BCryptEncrypt(aes->get(), reinterpret_cast<PUCHAR>(plain->bytes().data()),
            static_cast<ULONG>(plain->bytes().size()), nullptr, working_iv, sizeof(working_iv),
            reinterpret_cast<PUCHAR>(ciphertext.data()), static_cast<ULONG>(ciphertext.size()), &written,
            BCRYPT_BLOCK_PADDING);
        if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptEncrypt", status);
        ciphertext.resize(written);
        return encode_encrypted_key(blob(salt), iterations, blob(iv), blob(ciphertext));
    }

    result<bool> matches(byte_view spki) const override;

    result<bytes> sign_hash(signature_scheme requested, byte_view digest) const override
    {
        const bool rsa = rsa_scheme(requested);
        signature_padding padding(requested);
        bytes signature(rsa ? bits / 8 : 64);
        ULONG size = 0;
        auto status = BCryptSignHash(key.get(), padding.info(),
            reinterpret_cast<PUCHAR>(const_cast<std::byte*>(digest.data())), static_cast<ULONG>(digest.size()),
            reinterpret_cast<PUCHAR>(signature.data()), static_cast<ULONG>(signature.size()), &size,
            padding.flags);
        if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptSignHash", status);
        if (size != signature.size()) return std::unexpected(error{ssc::errc::provider_failure, "BCryptSignHash size"});
        if (rsa) return signature;

        return encode_ec_signature(signature);
    }

    bcrypt_key key;
};

result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy)
{
    BCRYPT_KEY_HANDLE handle = nullptr;
    auto algorithm = rsa_scheme(scheme) ? BCRYPT_RSA_ALG_HANDLE : BCRYPT_ECDSA_P256_ALG_HANDLE;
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
    const bool rsa = rsa_scheme(scheme);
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
    const bool rsa = rsa_scheme(input.scheme);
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

static LPCWSTR public_blob_type(signature_scheme scheme)
{
    return rsa_scheme(scheme) ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB;
}

static result<bool> matches_public_blob(signature_scheme scheme, const bytes& expected, byte_view spki)
{
    auto other = import_public_key(scheme, spki);
    // Another named EC curve is a parameter mismatch, not a provider failure.
    if (!other && other.error().code == key_errc::incompatible_key) return false;
    if (!other) return std::unexpected(other.error());
    auto actual = public_blob(other->get(), public_blob_type(scheme));
    if (!actual) return std::unexpected(actual.error());
    return *actual == expected;
}

result<bool> cng_private_key::matches(byte_view spki) const
{
    auto expected = public_blob(key.get(), public_blob_type(scheme));
    if (!expected) return std::unexpected(expected.error());
    return matches_public_blob(scheme, *expected, spki);
}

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

    NCRYPT_KEY_HANDLE key = 0;
    BOOL owned = FALSE;
    std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner{nullptr, CertFreeCertificateContext};
    bytes spki;
    bytes public_key_blob;
};

extern "C++" result<private_key> acquire_ncrypt_key(provider_context ctx, PCCERT_CONTEXT cert,
    signature_scheme scheme, unsigned bits, byte_view spki)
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
    if (!(usage & NCRYPT_ALLOW_SIGNING_FLAG)) {
        return std::unexpected(error{key_errc::incompatible_key, "NCrypt signing usage"});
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

result<bool> cng_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature)
{
    auto key = import_public_key(scheme, spki);
    if (!key) return std::unexpected(key.error());
    const bool rsa = rsa_scheme(scheme);
    signature_padding padding(scheme);
    auto status = BCryptVerifySignature(key->get(), padding.info(),
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(digest.data())), static_cast<ULONG>(digest.size()),
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(signature.data())), static_cast<ULONG>(signature.size()),
        padding.flags);
    if (status == STATUS_INVALID_SIGNATURE) return false;
    if (rsa && status == STATUS_INVALID_PARAMETER) {
        // BCrypt can report an argument error when a wrong key's signature is >= the modulus.
        auto blob = public_blob(key->get(), BCRYPT_RSAPUBLIC_BLOB);
        if (!blob) return std::unexpected(blob.error());
        BCRYPT_RSAKEY_BLOB header{};
        if (blob->size() >= sizeof(header)) {
            std::memcpy(&header, blob->data(), sizeof(header));
            if (header.Magic == BCRYPT_RSAPUBLIC_MAGIC && header.cbModulus == signature.size() &&
                blob->size() == sizeof(header) + header.cbPublicExp + signature.size()) {
                auto modulus = byte_view(*blob).last(signature.size());
                if (!std::ranges::lexicographical_compare(signature, modulus)) return false;
            }
        }
    }
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptVerifySignature", status);
    return true;
}

}
