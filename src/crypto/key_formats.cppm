export module ssc.crypto.key_formats;
import std;
import ssc.crypto;

export namespace ssc::crypto::detail {

inline constexpr std::size_t max_key_pem = 32 * 1024;
inline constexpr std::size_t max_key_der = 16 * 1024;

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

inline constexpr int max_iterations = 1'000'000;
result<encrypted_key_input> inspect_pbes2(byte_view algorithm, byte_view ciphertext);
result<encrypted_key_input> inspect_encrypted_key(byte_view input);
result<secure_buffer> decrypt_pbes2(const provider_context& ctx, byte_view password, const encrypted_key_input& input);

inline std::unexpected<error> decryption_failed()
{
    return std::unexpected(error{key_errc::key_decryption_failed, "decrypt PKCS#8"});
}

std::unexpected<error> invalid_key(std::string_view operation)
{
    return std::unexpected(error{key_errc::invalid_key_encoding, operation});
}

bool equals(byte_view encoded, std::string_view expected)
{
    return std::ranges::equal(encoded, std::as_bytes(std::span(expected)));
}

}
