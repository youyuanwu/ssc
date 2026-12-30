module;
#ifdef SSC_ENABLE_OPENSSL
#include <openssl/types.h>
#endif
#ifdef SSC_ENABLE_CNG
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#endif

export module ssc.crypto.backend;
import std;
export import ssc.crypto;
export import ssc.crypto.keys;

export namespace ssc::crypto::detail {

extern "C++" {
struct hash_state {
    virtual ~hash_state() = default;
    virtual result<void> update(byte_view input) = 0;
    virtual result<bytes> finish(bool reset) = 0;
};
}

using state_ptr = std::unique_ptr<hash_state>;

#ifdef SSC_ENABLE_OPENSSL
result<void> sign_certificate(const private_key& signer, signature_scheme scheme, X509* certificate);
#endif
#ifdef SSC_ENABLE_CNG
result<private_key> acquire_ncrypt_key(provider_context ctx, PCCERT_CONTEXT cert,
    signature_scheme scheme, unsigned bits, byte_view spki);
#endif

result<state_ptr> make_openssl_hash(hash_algorithm algorithm);
result<bytes> openssl_digest(hash_algorithm algorithm, byte_view input);
result<bytes> openssl_hmac(hash_algorithm algorithm, byte_view key, byte_view input);
result<state_ptr> make_cng_hash(hash_algorithm algorithm);
result<bytes> cng_digest(hash_algorithm algorithm, byte_view input);
result<bytes> cng_hmac(hash_algorithm algorithm, byte_view key, byte_view input);

inline bool valid_policy(key_export_policy policy)
{
    return policy == key_export_policy::non_exportable || policy == key_export_policy::exportable;
}

inline bool supported_rsa_bits(unsigned bits) { return bits == 2048 || bits == 3072 || bits == 4096; }

struct key_input {
    private_key_format format;
    signature_scheme scheme;
    unsigned bits;
    byte_view encoded;
};

struct encrypted_key_input {
    byte_view salt;
    int iterations;
    byte_view iv;
    byte_view ciphertext;
};

inline std::unexpected<error> decryption_failed()
{
    return std::unexpected(error{key_errc::key_decryption_failed, "decrypt PKCS#8"});
}

result<secure_buffer> decrypt_openssl_key(byte_view password, const encrypted_key_input& input);
result<secure_buffer> decrypt_cng_key(byte_view password, const encrypted_key_input& input);

result<key_ptr> generate_openssl_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy);
result<key_ptr> generate_cng_key(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy);
result<key_ptr> import_openssl_key(provider_context ctx, const key_input& input, key_export_policy policy);
result<key_ptr> import_cng_key(provider_context ctx, const key_input& input, key_export_policy policy);
result<bool> openssl_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);
result<bool> cng_verify(signature_scheme scheme, byte_view spki, byte_view digest, byte_view signature);
result<void> openssl_encode_base64_lines(byte_view der, std::span<char> output);
result<void> cng_encode_base64_lines(byte_view der, std::span<char> output);
result<void> openssl_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size);
result<void> cng_decode_base64(std::string_view text, std::span<std::byte> output, std::size_t size);

}
