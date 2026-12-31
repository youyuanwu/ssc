module ssc.crypto.windows;
import std;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::crypto::detail {

result<bytes> encode_ec_signature(bytes& signature)
{
    // CNG emits big-endian r || s; Crypt32 encodes little-endian unsigned blobs.
    std::ranges::reverse(signature);
    auto data = reinterpret_cast<BYTE*>(signature.data());
    CERT_ECC_SIGNATURE pair{{32, data + 32}, {32, data}};
    return encode_object(X509_ECC_SIGNATURE, &pair);
}

result<bytes> cng_private_key::export_spki() const
{
    return export_public_info(scheme, "CryptExportPublicKeyInfoFromBCryptKeyHandle",
        [&](LPSTR oid, CERT_PUBLIC_KEY_INFO* info, DWORD* size) {
            return CryptExportPublicKeyInfoFromBCryptKeyHandle(key.get(), X509_ASN_ENCODING, oid, 0, nullptr, info, size);
        });
}

result<bytes> cng_private_key::sign_hash(signature_scheme requested, byte_view digest) const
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

result<secure_buffer> cng_private_key::unwrap_oaep_sha256(byte_view encrypted) const
{
    BCRYPT_OAEP_PADDING_INFO padding{BCRYPT_SHA256_ALGORITHM, nullptr, 0};
    secure_buffer secret(bits / 8);
    ULONG size = 0;
    auto status = BCryptDecrypt(key.get(), reinterpret_cast<PUCHAR>(const_cast<std::byte*>(encrypted.data())),
        static_cast<ULONG>(encrypted.size()), &padding, nullptr, 0, reinterpret_cast<PUCHAR>(secret.bytes().data()),
        static_cast<ULONG>(secret.bytes().size()), &size, BCRYPT_PAD_OAEP);
    if (!BCRYPT_SUCCESS(status) && status != STATUS_UNSUCCESSFUL && status != STATUS_DATA_ERROR &&
        status != STATUS_INVALID_PARAMETER) {
        return key_failure("BCryptDecrypt(RSA-OAEP)", status);
    }
    if (!BCRYPT_SUCCESS(status) || size != 32) {
        return std::unexpected(error{key_errc::key_decryption_failed, "RSA-OAEP"});
    }
    secret.resize(size);
    return secret;
}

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

static result<bcrypt_key> import_public_key(CERT_PUBLIC_KEY_INFO& info)
{
    BCRYPT_KEY_HANDLE handle = nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &info, CRYPT_OID_INFO_PUBKEY_SIGN_KEY_FLAG, nullptr, &handle)) {
        return crypt_failure("CryptImportPublicKeyInfoEx2");
    }
    return bcrypt_key(handle, BCryptDestroyKey);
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
    return import_public_key(*info);
}

result<bytes> public_blob(BCRYPT_KEY_HANDLE key, LPCWSTR type)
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

result<bool> matches_public_blob(signature_scheme scheme, const bytes& expected, byte_view spki)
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

// BCrypt and Crypt32 can report an argument error when a wrong key's signature is >= the modulus.
static result<bool> rsa_signature_out_of_range(BCRYPT_KEY_HANDLE key, byte_view signature)
{
    auto blob = public_blob(key, BCRYPT_RSAPUBLIC_BLOB);
    if (!blob) return std::unexpected(blob.error());
    BCRYPT_RSAKEY_BLOB header{};
    if (blob->size() < sizeof(header)) return std::unexpected(error{ssc::errc::provider_failure, "RSA public blob"});
    std::memcpy(&header, blob->data(), sizeof(header));
    if (header.Magic != BCRYPT_RSAPUBLIC_MAGIC || blob->size() != sizeof(header) + header.cbPublicExp + header.cbModulus) {
        return std::unexpected(error{ssc::errc::provider_failure, "RSA public blob"});
    }
    return signature.size() != header.cbModulus ||
        !std::ranges::lexicographical_compare(signature, byte_view(*blob).last(header.cbModulus));
}

result<bool> rsa_signature_out_of_range(CERT_PUBLIC_KEY_INFO& info, byte_view signature)
{
    auto key = import_public_key(info);
    if (!key) return std::unexpected(key.error());
    return rsa_signature_out_of_range(key->get(), signature);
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
        auto outside = rsa_signature_out_of_range(key->get(), signature);
        if (!outside) return std::unexpected(outside.error());
        if (*outside) return false;
    }
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptVerifySignature", status);
    return true;
}

}
