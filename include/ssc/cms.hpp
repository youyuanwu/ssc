#pragma once

#include <ssc/x509.hpp>

namespace ssc::cms {

enum class errc { invalid_envelope = 1, recipient_not_found, decryption_failed, invalid_signed_data };
[[nodiscard]] std::error_code make_error_code(errc code) noexcept;

enum class encryption_profile { rsa_oaep_sha256_aes256_cbc };
enum class recipient_identifier { issuer_and_serial_number, subject_key_identifier };

// EnvelopedData encrypts binary content but does not authenticate it or the sender.
[[nodiscard]] result<bytes> encrypt(byte_view data, const x509::certificate_collection& recipients,
    encryption_profile profile, recipient_identifier identifier = recipient_identifier::issuer_and_serial_number);
[[nodiscard]] result<secure_buffer> decrypt(byte_view envelope, const x509::certificate_collection& identities);

enum class signature_mode { attached, detached };

// Signature only: the embedded signer is not a trusted identity.
struct signature_check {
    bool signature_valid;
    x509::certificate signer;
    crypto::signature_scheme scheme;
    bytes content; // Only returned for a valid attached signature.
};

[[nodiscard]] result<bytes> sign(byte_view data, const x509::certificate& signer,
    signature_mode mode, crypto::signature_scheme scheme);
[[nodiscard]] result<signature_check> check_signature(const provider_context& ctx, byte_view message);
[[nodiscard]] result<signature_check> check_detached_signature(const provider_context& ctx,
    byte_view message, byte_view content);

}

template<> struct std::is_error_code_enum<ssc::cms::errc> : std::true_type {};
