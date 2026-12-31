module ssc.crypto.openssl;
import std;
import ssc.native.openssl;

using namespace ssc::native::openssl;

namespace ssc::crypto::detail {

result<void> configure_padding(EVP_PKEY_CTX* op, signature_scheme scheme)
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

result<bytes> openssl_private_key::export_spki() const
{
    int size = i2d_PUBKEY(key.get(), nullptr);
    if (size <= 0) return key_failure("i2d_PUBKEY");
    bytes der(size);
    auto cursor = reinterpret_cast<unsigned char*>(der.data());
    if (i2d_PUBKEY(key.get(), &cursor) != size) return key_failure("i2d_PUBKEY");
    return der;
}

result<bool> openssl_private_key::matches(byte_view spki) const
{
    auto other = import_public_key(spki);
    if (!other) return std::unexpected(other.error());
    int equal = EVP_PKEY_eq(key.get(), other->get());
    if (equal == -2) return key_failure("EVP_PKEY_eq");
    return equal == 1;
}

result<bytes> openssl_private_key::sign_hash(signature_scheme requested, byte_view digest) const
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

EVP_PKEY* openssl_handle(const private_key& key)
{
    auto retained = private_key_impl::retain(key);
    if (!retained || retained->context.selected_provider() != provider::openssl) return nullptr;
    return static_cast<const openssl_private_key&>(*retained).key.get();
}

static result<void> sign_object(const private_key& signer, signature_scheme scheme, auto* object,
    auto sign, std::string_view operation)
{
    auto key = openssl_handle(signer);
    if (!key) return std::unexpected(error{ssc::errc::provider_mismatch, operation});
    if constexpr (std::same_as<decltype(object), X509*>) {
        if (X509_set_pubkey(object, key) != 1) return key_failure("X509_set_pubkey");
    }
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    EVP_PKEY_CTX* op = nullptr;
    if (!ctx || EVP_DigestSignInit(ctx.get(), &op, EVP_sha256(), nullptr, key) != 1) {
        return key_failure("EVP_DigestSignInit");
    }
    if (auto status = configure_padding(op, scheme); !status) return status;
    if (sign(object, ctx.get()) <= 0) return key_failure(operation);
    return {};
}

result<void> sign_certificate(const private_key& signer, signature_scheme scheme, X509* certificate)
{
    return sign_object(signer, scheme, certificate, X509_sign_ctx, "X509_sign_ctx");
}

result<void> sign_crl(const private_key& signer, signature_scheme scheme, X509_CRL* crl)
{
    return sign_object(signer, scheme, crl, X509_CRL_sign_ctx, "X509_CRL_sign_ctx");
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
