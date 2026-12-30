#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <utility>
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

#include "signing.hpp"

namespace ssc::crypto::detail {

static std::unexpected<error> key_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

using base64_context = std::unique_ptr<EVP_ENCODE_CTX, decltype(&EVP_ENCODE_CTX_free)>;

result<void> openssl_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size)
{
    base64_context ctx(EVP_ENCODE_CTX_new(), EVP_ENCODE_CTX_free);
    if (!ctx) return key_failure("EVP_ENCODE_CTX_new");
    EVP_DecodeInit(ctx.get());
    auto data = reinterpret_cast<unsigned char*>(output.data());
    int written = 0, tail = 0;
    if (EVP_DecodeUpdate(ctx.get(), data, &written, reinterpret_cast<const unsigned char*>(text.data()),
        static_cast<int>(text.size())) < 0) return key_failure("EVP_DecodeUpdate");
    if (EVP_DecodeFinal(ctx.get(), data + written, &tail) != 1) return key_failure("EVP_DecodeFinal");
    if (static_cast<std::size_t>(written + tail) != size) {
        return std::unexpected(error{ssc::errc::provider_failure, "EVP_DecodeUpdate size"});
    }
    return {};
}

result<void> openssl_encode_base64_lines(byte_view der, std::span<char> output)
{
    base64_context ctx(EVP_ENCODE_CTX_new(), EVP_ENCODE_CTX_free);
    if (!ctx) return key_failure("EVP_ENCODE_CTX_new");
    EVP_EncodeInit(ctx.get());
    auto data = reinterpret_cast<unsigned char*>(output.data());
    int written = 0, tail = 0;
    if (EVP_EncodeUpdate(ctx.get(), data, &written, reinterpret_cast<const unsigned char*>(der.data()),
        static_cast<int>(der.size())) != 1) return key_failure("EVP_EncodeUpdate");
    EVP_EncodeFinal(ctx.get(), data + written, &tail);
    if (static_cast<std::size_t>(written + tail) + 1 != output.size()) {
        return std::unexpected(error{ssc::errc::provider_failure, "EVP_EncodeUpdate size"});
    }
    return {};
}

using evp_key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using evp_operation = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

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

static result<void> configure_padding(EVP_PKEY_CTX* op, signature_scheme scheme)
{
    if (scheme == signature_scheme::ecdsa_p256_sha256) return {};
    if (scheme == signature_scheme::rsa_pkcs1_sha256) {
        if (EVP_PKEY_CTX_set_rsa_padding(op, RSA_PKCS1_PADDING) <= 0) return key_failure("RSA PKCS#1 padding");
        return {};
    }
    if (EVP_PKEY_CTX_set_rsa_padding(op, RSA_PKCS1_PSS_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(op, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(op, RSA_PSS_SALTLEN_DIGEST) <= 0) {
        return key_failure("RSA-PSS parameters");
    }
    return {};
}

static result<evp_operation> signature_operation(EVP_PKEY* key, signature_scheme scheme, bool signing)
{
    evp_operation op(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr), EVP_PKEY_CTX_free);
    if (!op) return key_failure("EVP_PKEY_CTX_new_from_pkey");
    if ((signing ? EVP_PKEY_sign_init(op.get()) : EVP_PKEY_verify_init(op.get())) <= 0) {
        return key_failure(signing ? "EVP_PKEY_sign_init" : "EVP_PKEY_verify_init");
    }
    if (EVP_PKEY_CTX_set_signature_md(op.get(), EVP_sha256()) <= 0) return key_failure("EVP_PKEY_CTX_set_signature_md");
    if (auto status = configure_padding(op.get(), scheme); !status) return std::unexpected(status.error());
    return op;
}

static result<evp_key> import_public_key(byte_view spki)
{
    auto cursor = reinterpret_cast<const unsigned char*>(spki.data());
    auto end = cursor + spki.size();
    evp_key key(d2i_PUBKEY(nullptr, &cursor, static_cast<long>(spki.size())), EVP_PKEY_free);
    if (!key || cursor != end) return key_failure("d2i_PUBKEY");
    return key;
}

struct openssl_private_key final : private_key_impl {
    openssl_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy, evp_key handle)
        : private_key_impl(ctx, scheme, bits, policy), key(std::move(handle)) {}

    result<bytes> export_spki() const override
    {
        int size = i2d_PUBKEY(key.get(), nullptr);
        if (size <= 0) return key_failure("i2d_PUBKEY");
        bytes der(size);
        auto cursor = reinterpret_cast<unsigned char*>(der.data());
        if (i2d_PUBKEY(key.get(), &cursor) != size) return key_failure("i2d_PUBKEY");
        return der;
    }

    result<secure_buffer> export_pkcs8() const override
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

    result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const override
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

    result<bool> matches(byte_view spki) const override
    {
        auto other = import_public_key(spki);
        if (!other) return std::unexpected(other.error());
        int equal = EVP_PKEY_eq(key.get(), other->get());
        if (equal == -2) return key_failure("EVP_PKEY_eq");
        return equal == 1;
    }

    result<bytes> sign_hash(signature_scheme requested, byte_view digest) const override
    {
        auto op = signature_operation(key.get(), requested, true);
        if (!op) return std::unexpected(op.error());
        auto data = reinterpret_cast<const unsigned char*>(digest.data());
        std::size_t size = 0;
        if (EVP_PKEY_sign(op->get(), nullptr, &size, data, digest.size()) <= 0) return key_failure("EVP_PKEY_sign");
        bytes signature(size);
        if (EVP_PKEY_sign(op->get(), reinterpret_cast<unsigned char*>(signature.data()), &size,
            data, digest.size()) <= 0) return key_failure("EVP_PKEY_sign");
        signature.resize(size);
        return signature;
    }

    evp_key key;
};

extern "C++" result<void> sign_certificate(const private_key& signer, signature_scheme scheme, X509* certificate)
{
    auto retained = private_key_impl::retain(signer);
    if (!retained || retained->context.selected_provider() != provider::openssl) {
        return std::unexpected(error{ssc::errc::provider_mismatch, "X509_sign_ctx"});
    }
    auto key = static_cast<const openssl_private_key&>(*retained).key.get();
    if (X509_set_pubkey(certificate, key) != 1) return key_failure("X509_set_pubkey");
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_PKEY_CTX* op = nullptr;
    if (!ctx || EVP_DigestSignInit(ctx.get(), &op, EVP_sha256(), nullptr, key) != 1) {
        return key_failure("EVP_DigestSignInit");
    }
    if (auto status = configure_padding(op, scheme); !status) return status;
    if (X509_sign_ctx(certificate, ctx.get()) <= 0) return key_failure("X509_sign_ctx");
    return {};
}

result<key_ptr> generate_openssl_key(provider_context ctx, signature_scheme scheme, unsigned bits,
    key_export_policy policy)
{
    evp_key key(rsa_scheme(scheme)
        ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(bits))
        : EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    if (!key) return key_failure("EVP_PKEY_Q_keygen");
    return std::make_shared<openssl_private_key>(ctx, scheme, bits, policy, std::move(key));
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

result<bool> openssl_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature)
{
    auto key = import_public_key(spki);
    if (!key) return std::unexpected(key.error());
    if (scheme == signature_scheme::ecdsa_p256_sha256) {
        char name[80];
        if (EVP_PKEY_get_group_name(key->get(), name, sizeof(name), nullptr) != 1) {
            return key_failure("EVP_PKEY_get_group_name");
        }
        if (OBJ_txt2nid(name) != NID_X9_62_prime256v1) {
            return std::unexpected(error{key_errc::incompatible_key, "ECDSA P-256"});
        }
    }
    auto op = signature_operation(key->get(), scheme, false);
    if (!op) return std::unexpected(op.error());
    ERR_set_mark();
    int status = EVP_PKEY_verify(op->get(), reinterpret_cast<const unsigned char*>(signature.data()),
        signature.size(), reinterpret_cast<const unsigned char*>(digest.data()), digest.size());
    auto native = ERR_peek_last_error();
    ERR_pop_to_mark();
    if (status < 0) {
        return std::unexpected(error{ssc::errc::provider_failure, "EVP_PKEY_verify", error_source::openssl, native});
    }
    return status == 1;
}

}
