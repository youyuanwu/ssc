module;

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>

module ssc.crypto.openssl;
import std;

namespace ssc::crypto::detail {

static const char* password_data(byte_view password)
{
    return password.empty() ? "" : reinterpret_cast<const char*>(password.data());
}

result<secure_buffer> decrypt_openssl_key(byte_view password, const encrypted_key_input& input)
{
    secure_buffer key(32);
    auto secret = reinterpret_cast<unsigned char*>(key.bytes().data());
    if (PKCS5_PBKDF2_HMAC(password_data(password), static_cast<int>(password.size()),
        reinterpret_cast<const unsigned char*>(input.salt.data()), static_cast<int>(input.salt.size()),
        input.iterations, EVP_sha256(), 32, secret) != 1) return key_failure("PKCS5_PBKDF2_HMAC");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) return key_failure("EVP_CIPHER_CTX_new");
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, secret,
        reinterpret_cast<const unsigned char*>(input.iv.data())) != 1) return key_failure("EVP_DecryptInit_ex");
    secure_buffer plain(input.ciphertext.size() + 16);
    auto out = reinterpret_cast<unsigned char*>(plain.bytes().data());
    int written = 0, tail = 0;
    if (EVP_DecryptUpdate(ctx.get(), out, &written, reinterpret_cast<const unsigned char*>(input.ciphertext.data()),
        static_cast<int>(input.ciphertext.size())) != 1) return key_failure("EVP_DecryptUpdate");
    const bool marked = ERR_set_mark() == 1;
    const int status = EVP_DecryptFinal_ex(ctx.get(), out + written, &tail);
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    if (status != 1) return decryption_failed();
    plain.resize(static_cast<std::size_t>(written + tail));
    return plain;
}

result<secure_buffer> openssl_private_key::export_pkcs8() const
{
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
        EVP_PKEY2PKCS8(key.get()), PKCS8_PRIV_KEY_INFO_free);
    if (!info) return key_failure("EVP_PKEY2PKCS8");
    int size = i2d_PKCS8_PRIV_KEY_INFO(info.get(), nullptr);
    if (size <= 0) return key_failure("i2d_PKCS8_PRIV_KEY_INFO");
    secure_buffer der(size);
    auto cursor = reinterpret_cast<unsigned char*>(der.bytes().data());
    if (i2d_PKCS8_PRIV_KEY_INFO(info.get(), &cursor) != size) return key_failure("i2d_PKCS8_PRIV_KEY_INFO");
    return der;
}

result<secure_buffer> openssl_private_key::export_encrypted_pkcs8(byte_view password, int iterations) const
{
    std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
        EVP_PKEY2PKCS8(key.get()), PKCS8_PRIV_KEY_INFO_free);
    if (!info) return key_failure("EVP_PKEY2PKCS8");
    std::unique_ptr<X509_ALGOR, decltype(&X509_ALGOR_free)> params(
        PKCS5_pbe2_set_iv(EVP_aes_256_cbc(), iterations, nullptr, 16, nullptr, NID_hmacWithSHA256),
        X509_ALGOR_free);
    if (!params) return key_failure("PKCS5_pbe2_set_iv");
    std::unique_ptr<X509_SIG, decltype(&X509_SIG_free)> encrypted(
        PKCS8_set0_pbe(password_data(password), static_cast<int>(password.size()), info.get(), params.get()),
        X509_SIG_free);
    if (!encrypted) return key_failure("PKCS8_set0_pbe");
    params.release();
    int size = i2d_X509_SIG(encrypted.get(), nullptr);
    if (size <= 0) return key_failure("i2d_X509_SIG");
    secure_buffer der(size);
    auto cursor = reinterpret_cast<unsigned char*>(der.bytes().data());
    if (i2d_X509_SIG(encrypted.get(), &cursor) != size) return key_failure("i2d_X509_SIG");
    return der;
}

result<key_ptr> import_openssl_key(provider_context ctx, const key_input& input, key_export_policy policy)
{
    auto cursor = reinterpret_cast<const unsigned char*>(input.encoded.data());
    auto end = cursor + input.encoded.size();
    int type = rsa_scheme(input.scheme) ? EVP_PKEY_RSA : EVP_PKEY_EC;
    auto size = static_cast<long>(input.encoded.size());
    auto invalid = [](std::string_view operation) {
        return std::unexpected(error{key_errc::invalid_key_encoding, operation, error_source::openssl, ERR_peek_last_error()});
    };
    evp_key key(nullptr, EVP_PKEY_free);
    if (input.format == private_key_format::pkcs8) {
        std::unique_ptr<PKCS8_PRIV_KEY_INFO, decltype(&PKCS8_PRIV_KEY_INFO_free)> info(
            d2i_PKCS8_PRIV_KEY_INFO(nullptr, &cursor, size), PKCS8_PRIV_KEY_INFO_free);
        if (!info || cursor != end) return invalid("d2i_PKCS8_PRIV_KEY_INFO");
        key.reset(EVP_PKCS82PKEY(info.get()));
        if (!key) return invalid("EVP_PKCS82PKEY");
    } else {
        key.reset(d2i_PrivateKey(type, nullptr, &cursor, size));
        if (!key || cursor != end) return invalid("d2i_PrivateKey");
    }
    if (EVP_PKEY_get_base_id(key.get()) != type || EVP_PKEY_get_bits(key.get()) != static_cast<int>(input.bits)) {
        return std::unexpected(error{key_errc::incompatible_key, "private key algorithm or size"});
    }
    evp_operation check(EVP_PKEY_CTX_new_from_pkey(nullptr, key.get(), nullptr), EVP_PKEY_CTX_free);
    if (!check) return key_failure("EVP_PKEY_CTX_new_from_pkey");
    int valid = EVP_PKEY_pairwise_check(check.get());
    if (valid < 0) return key_failure("EVP_PKEY_pairwise_check");
    if (!valid) return std::unexpected(error{key_errc::invalid_key_encoding, "EVP_PKEY_pairwise_check",
        error_source::openssl, ERR_peek_last_error()});
    return std::make_shared<openssl_private_key>(ctx, input.scheme, input.bits, policy, std::move(key));
}

}
