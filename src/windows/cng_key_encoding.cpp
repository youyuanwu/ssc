module ssc.crypto.windows;
import std;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::crypto::detail {

static result<bcrypt_key> aes_key(byte_view secret)
{
    if (secret.size() != 32) return std::unexpected(error{ssc::errc::invalid_argument, "AES-256 key"});
    BCRYPT_KEY_HANDLE handle = nullptr;
    auto status = BCryptGenerateSymmetricKey(BCRYPT_AES_CBC_ALG_HANDLE, &handle, nullptr, 0,
        reinterpret_cast<PUCHAR>(const_cast<std::byte*>(secret.data())), 32, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptGenerateSymmetricKey", status);
    return bcrypt_key(handle, BCryptDestroyKey);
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
    return aes_key(secret.bytes());
}

static result<secure_buffer> decrypt_cbc(BCRYPT_KEY_HANDLE key, byte_view initial_iv, byte_view ciphertext)
{
    BYTE iv[16];
    if (initial_iv.size() != sizeof(iv) || ciphertext.size() > std::numeric_limits<ULONG>::max()) {
        return std::unexpected(error{ssc::errc::invalid_argument, "AES-256-CBC"});
    }
    std::memcpy(iv, initial_iv.data(), sizeof(iv));
    const auto size = static_cast<ULONG>(ciphertext.size());
    secure_buffer plain(size);
    ULONG written = 0;
    auto status = BCryptDecrypt(key, reinterpret_cast<PUCHAR>(const_cast<std::byte*>(ciphertext.data())),
        size, nullptr, iv, sizeof(iv), reinterpret_cast<PUCHAR>(plain.bytes().data()), size, &written, BCRYPT_BLOCK_PADDING);
    if (status == STATUS_UNSUCCESSFUL || status == STATUS_DATA_ERROR) {
        return std::unexpected(error{key_errc::key_decryption_failed, "AES-256-CBC"});
    }
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptDecrypt", status);
    plain.resize(written);
    return plain;
}

result<secure_buffer> decrypt_cng_key(byte_view password, const encrypted_key_input& input)
{
    auto key = derive_aes_key(password, input.salt, input.iterations);
    if (!key) return std::unexpected(key.error());
    return decrypt_cbc(key->get(), input.iv, input.ciphertext);
}

result<secure_buffer> cng_decrypt_aes256_cbc(byte_view secret, byte_view iv, byte_view ciphertext)
{
    auto key = aes_key(secret);
    if (!key) return std::unexpected(key.error());
    return decrypt_cbc(key->get(), iv, ciphertext);
}

static CRYPT_DATA_BLOB blob(std::span<std::byte> data)
{
    return {static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(data.data())};
}

result<bytes> encode_sequence(std::span<CRYPT_DER_BLOB> fields)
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
    auto sha256 = std::to_array(PKCS12_PBKDF2_ID_HMAC_SHA256);
    BYTE null_der[]{5, 0};
    CRYPT_ALGORITHM_IDENTIFIER prf{sha256.data(), {2, null_der}};
    auto prf_der = encode_object(X509_ALGORITHM_IDENTIFIER, &prf);
    if (!prf_der) return std::unexpected(prf_der.error());
    CRYPT_DER_BLOB fields[]{blob(*salt_der), blob(*count), blob(*prf_der)};
    auto params = encode_sequence(fields);
    if (!params) return std::unexpected(params.error());
    auto pbkdf2 = std::to_array(szOID_PKCS_5_PBKDF2);
    CRYPT_ALGORITHM_IDENTIFIER kdf{pbkdf2.data(), blob(*params)};
    auto kdf_der = encode_object(X509_ALGORITHM_IDENTIFIER, &kdf);
    if (!kdf_der) return std::unexpected(kdf_der.error());
    auto iv_der = encode_object(X509_OCTET_STRING, &iv);
    if (!iv_der) return std::unexpected(iv_der.error());
    auto aes = std::to_array(szOID_NIST_AES256_CBC);
    CRYPT_ALGORITHM_IDENTIFIER cipher{aes.data(), blob(*iv_der)};
    auto cipher_der = encode_object(X509_ALGORITHM_IDENTIFIER, &cipher);
    if (!cipher_der) return std::unexpected(cipher_der.error());
    CRYPT_DER_BLOB algorithms[]{blob(*kdf_der), blob(*cipher_der)};
    auto pbes2_params = encode_sequence(algorithms);
    if (!pbes2_params) return std::unexpected(pbes2_params.error());
    auto pbes2 = std::to_array(szOID_PKCS_5_PBES2);
    CRYPT_ENCRYPTED_PRIVATE_KEY_INFO info{{pbes2.data(), blob(*pbes2_params)}, ciphertext};
    return encode_object<secure_buffer>(PKCS_ENCRYPTED_PRIVATE_KEY_INFO, &info);
}

result<secure_buffer> cng_private_key::export_private_blob(LPCWSTR type) const
{
    if (policy != key_export_policy::exportable) {
        return std::unexpected(error{key_errc::key_not_exportable, "BCryptExportKey"});
    }
    ULONG size = 0;
    auto status = BCryptExportKey(key.get(), nullptr, type, nullptr, 0, &size, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);
    secure_buffer blob(size);
    auto data = reinterpret_cast<PUCHAR>(blob.bytes().data());
    status = BCryptExportKey(key.get(), nullptr, type, data, size, &size, 0);
    if (!BCRYPT_SUCCESS(status)) return key_failure("BCryptExportKey", status);
    blob.resize(size);
    return blob;
}

result<secure_buffer> cng_private_key::export_pkcs8() const
{
    const bool rsa = rsa_scheme(scheme);
    auto blob = export_private_blob(rsa ? BCRYPT_RSAFULLPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB);
    if (!blob) return std::unexpected(blob.error());
    auto data = reinterpret_cast<PUCHAR>(blob->bytes().data());
    auto rsa_oid = std::to_array(szOID_RSA_RSA);
    auto ec_oid = std::to_array(szOID_ECC_PUBLIC_KEY);
    CRYPT_PRIVATE_KEY_INFO info{};
    info.Algorithm.pszObjId = rsa ? rsa_oid.data() : ec_oid.data();
    bytes parameters{std::byte{5}, std::byte{0}};
    auto encode_inner = [&]() -> result<secure_buffer> {
        if (rsa) return encode_object<secure_buffer>(CNG_RSA_PRIVATE_KEY_BLOB, data);
        if (blob->bytes().size() != sizeof(BCRYPT_ECCKEY_BLOB) + 96) {
            return std::unexpected(error{ssc::errc::provider_failure, "P-256 private blob size"});
        }
        auto curve = std::to_array(szOID_ECC_CURVE_P256);
        LPSTR name = curve.data();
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

result<secure_buffer> cng_private_key::export_encrypted_pkcs8(byte_view password, int iterations) const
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

}
