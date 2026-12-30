export module ssc.cms.backend;
import std;
export import ssc.cms;

export namespace ssc::cms::detail {

inline constexpr std::size_t max_plaintext = 16 * 1024 * 1024;
inline constexpr std::size_t max_envelope = 24 * 1024 * 1024;
inline constexpr std::size_t max_recipients = 64;
inline constexpr std::size_t max_identifier = 64 * 1024;
inline constexpr std::size_t max_identities = 4096;

struct recipient {
    byte_view issuer;
    byte_view serial;
    byte_view ski;
    byte_view encrypted_key;
};

struct envelope {
    std::vector<recipient> recipients;
    byte_view iv;
    byte_view ciphertext;
};

result<envelope> decode(byte_view encoded);
result<void> check_identifier_size(const x509::certificate&);
result<crypto::public_key> check_recipient(const x509::certificate&);
result<bytes> recipient_ski(const x509::certificate&);
using decrypt_recipient = std::function<result<secure_buffer>(const crypto::private_key&, std::size_t)>;
result<secure_buffer> try_identities(const envelope&, const x509::certificate_collection&, const decrypt_recipient&);
result<secure_buffer> openssl_decrypt(byte_view encoded, const envelope&, const x509::certificate_collection&);
result<secure_buffer> windows_decrypt(const envelope&, const x509::certificate_collection&);
result<bytes> openssl_encrypt(byte_view data, const x509::certificate_collection&, recipient_identifier);
result<bytes> windows_encrypt(byte_view data, const x509::certificate_collection&, recipient_identifier);

struct signed_data {
    byte_view certificate;
    byte_view issuer;
    byte_view serial;
    crypto::signature_scheme scheme;
    byte_view signature;
    std::optional<byte_view> content;
};

result<signed_data> decode_signed(byte_view encoded);
result<bytes> openssl_sign(byte_view, const x509::certificate&, const crypto::private_key&,
    signature_mode, crypto::signature_scheme);
result<bytes> windows_sign(byte_view, const x509::certificate&, const crypto::private_key&,
    signature_mode, crypto::signature_scheme);

}
