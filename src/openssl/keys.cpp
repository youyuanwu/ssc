#ifdef SSC_BUILD_MODULES
module;
#else
#include "../backend.hpp"
#include <utility>
#endif

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#ifdef SSC_BUILD_MODULES
module ssc.crypto.backend;
import std;
#endif

namespace ssc::crypto::detail {

static std::unexpected<error> key_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

result<std::string> openssl_encode_pem(byte_view der, const char* label)
{
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
    if (!bio || PEM_write_bio(bio.get(), label, "",
        reinterpret_cast<const unsigned char*>(der.data()), static_cast<long>(der.size())) <= 0) {
        return key_failure("PEM_write_bio");
    }
    char* text = nullptr;
    auto length = BIO_get_mem_data(bio.get(), &text);
    if (length <= 0) return key_failure("BIO_get_mem_data");
    if (text[length - 1] == '\n') --length;
    return std::string(text, length);
}

using evp_key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using evp_operation = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

static result<evp_operation> signature_operation(EVP_PKEY* key, signature_scheme scheme, bool signing)
{
    evp_operation op(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr), EVP_PKEY_CTX_free);
    if (!op) return key_failure("EVP_PKEY_CTX_new_from_pkey");
    if ((signing ? EVP_PKEY_sign_init(op.get()) : EVP_PKEY_verify_init(op.get())) <= 0) {
        return key_failure(signing ? "EVP_PKEY_sign_init" : "EVP_PKEY_verify_init");
    }
    if (EVP_PKEY_CTX_set_signature_md(op.get(), EVP_sha256()) <= 0) return key_failure("EVP_PKEY_CTX_set_signature_md");
    if (scheme == signature_scheme::rsa_pss_sha256) {
        if (EVP_PKEY_CTX_set_rsa_padding(op.get(), RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(op.get(), EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(op.get(), RSA_PSS_SALTLEN_DIGEST) <= 0) {
            return key_failure("RSA-PSS parameters");
        }
    }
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
    openssl_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, evp_key handle)
        : private_key_impl(ctx, scheme, bits), key(std::move(handle)) {}

    result<bytes> export_spki() const override
    {
        int size = i2d_PUBKEY(key.get(), nullptr);
        if (size <= 0) return key_failure("i2d_PUBKEY");
        bytes der(size);
        auto cursor = reinterpret_cast<unsigned char*>(der.data());
        if (i2d_PUBKEY(key.get(), &cursor) != size) return key_failure("i2d_PUBKEY");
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

    result<bytes> sign_hash(byte_view digest) const override
    {
        auto op = signature_operation(key.get(), scheme, true);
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

result<key_ptr> generate_openssl_key(provider_context ctx, signature_scheme scheme, unsigned bits)
{
    evp_key key(scheme == signature_scheme::rsa_pss_sha256
        ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(bits))
        : EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
    if (!key) return key_failure("EVP_PKEY_Q_keygen");
    return std::make_shared<openssl_private_key>(ctx, scheme, bits, std::move(key));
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
