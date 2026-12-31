export module ssc.crypto.openssl;
import std;
import ssc.native.openssl;
import ssc.crypto;
import ssc.crypto.keys;
import ssc.crypto.key_formats;

using namespace ssc::native::openssl;

export namespace ssc::crypto::detail {

result<secure_buffer> decrypt_openssl_key(byte_view password, const encrypted_key_input& input);
EVP_PKEY* openssl_handle(const private_key& key);
result<void> configure_padding(EVP_PKEY_CTX*, signature_scheme);
result<key_ptr> generate_openssl_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy);
result<key_ptr> import_openssl_key(provider_context ctx, const key_input& input, key_export_policy policy);
result<bool> openssl_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);

result<void> sign_certificate(const private_key& signer, signature_scheme scheme, X509* certificate);
result<void> sign_crl(const private_key& signer, signature_scheme scheme, X509_CRL* crl);

}

namespace ssc::crypto::detail {

std::unexpected<error> key_failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

using evp_key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using evp_operation = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

struct openssl_private_key final : private_key_impl {
    openssl_private_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy, evp_key handle)
        : private_key_impl(ctx, scheme, bits, policy), key(std::move(handle)) {}

    result<bytes> export_spki() const override;
    result<secure_buffer> export_pkcs8() const override;
    result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const override;
    result<bool> matches(byte_view spki) const override;
    result<bytes> sign_hash(signature_scheme requested, byte_view digest) const override;

    evp_key key;
};

}
