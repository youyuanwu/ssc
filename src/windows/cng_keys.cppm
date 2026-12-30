export module ssc.crypto.windows;
import std;
import ssc.native.windows;
import ssc.crypto;
import ssc.crypto.keys;
import ssc.crypto.key_formats;

using namespace ssc::native::windows;

export namespace ssc::crypto::detail {

result<bytes> encode_sequence(std::span<CRYPT_DER_BLOB> fields);
result<secure_buffer> decrypt_cng_key(byte_view password, const encrypted_key_input& input);
result<secure_buffer> cng_decrypt_aes256_cbc(byte_view key, byte_view iv, byte_view ciphertext);
result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy);
result<key_ptr> import_cng_key(provider_context ctx, const key_input& input, key_export_policy policy);
result<bool> cng_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);

enum class ncrypt_operation { sign, decrypt };
std::unexpected<error> ncrypt_failure(std::string_view operation, SECURITY_STATUS status);
result<private_key> acquire_ncrypt_key(provider_context ctx, PCCERT_CONTEXT cert,
    signature_scheme scheme, unsigned bits, byte_view spki, ncrypt_operation operation);

}

namespace ssc::crypto::detail {

using bcrypt_key = std::unique_ptr<void, decltype(&BCryptDestroyKey)>;

std::unexpected<error> key_failure(std::string_view operation, NTSTATUS status)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::bcrypt,
        static_cast<ULONG>(status)});
}

std::unexpected<error> crypt_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::crypt32, GetLastError()});
}

export template<class Buffer = bytes>
result<Buffer> encode_object(LPCSTR type, const void* object, DWORD encoding = X509_ASN_ENCODING)
{
    DWORD size = 0;
    if (!CryptEncodeObject(encoding, type, object, nullptr, &size)) return crypt_failure("CryptEncodeObject");
    Buffer der(size);
    std::span<std::byte> output;
    if constexpr (std::is_same_v<Buffer, secure_buffer>) output = der.bytes();
    else output = der;
    if (!CryptEncodeObject(encoding, type, object, reinterpret_cast<BYTE*>(output.data()), &size)) {
        return crypt_failure("CryptEncodeObject");
    }
    der.resize(size);
    return der;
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

result<bytes> encode_ec_signature(bytes& signature);

struct cng_private_key final : private_key_impl {
    cng_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy, bcrypt_key handle)
        : private_key_impl(ctx, scheme, bits, policy), key(std::move(handle)) {}

    result<bytes> export_spki() const override;
    result<secure_buffer> export_pkcs8() const override;
    result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const override;
    result<bool> matches(byte_view spki) const override;
    result<bytes> sign_hash(signature_scheme requested, byte_view digest) const override;
    result<secure_buffer> unwrap_oaep_sha256(byte_view encrypted) const override;

    bcrypt_key key;
};

LPCWSTR public_blob_type(signature_scheme scheme)
{
    return rsa_scheme(scheme) ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB;
}

result<bytes> public_blob(BCRYPT_KEY_HANDLE key, LPCWSTR type);
result<bool> matches_public_blob(signature_scheme scheme, const bytes& expected, byte_view spki);

}
