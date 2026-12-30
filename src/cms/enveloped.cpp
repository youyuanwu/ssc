import std;
import ssc.cms;
import ssc.cms.backend;
import ssc.x509.backend;

namespace ssc::cms {

std::error_code make_error_code(errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.cms"; }
        std::string message(int value) const override
        {
            switch (static_cast<errc>(value)) {
            case errc::invalid_envelope: return "Invalid CMS envelope";
            case errc::recipient_not_found: return "No matching CMS recipient with a private key";
            case errc::decryption_failed: return "CMS decryption failed";
            }
            return "Unknown SSC CMS error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

static result<bytes> encode(byte_view data, const x509::certificate_collection& recipients, recipient_identifier id)
{
    switch (recipients.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::windows_encrypt(data, recipients, id);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_encrypt(data, recipients, id);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "CMS encryption"});
    }
}

result<bytes> encrypt(byte_view data, const x509::certificate_collection& recipients,
    encryption_profile profile, recipient_identifier id)
{
    if (profile != encryption_profile::rsa_oaep_sha256_aes256_cbc || recipients.empty() ||
        (id != recipient_identifier::issuer_and_serial_number && id != recipient_identifier::subject_key_identifier)) {
        return std::unexpected(error{ssc::errc::invalid_argument, "CMS encryption"});
    }
    if (data.size() > detail::max_plaintext || recipients.size() > detail::max_recipients) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS encryption"});
    }
    for (const auto& cert : recipients) {
        if (auto status = detail::check_recipient(cert); !status) return std::unexpected(status.error());
        if (id == recipient_identifier::issuer_and_serial_number) {
            auto issuer = x509::detail::backend::native(cert).encoded_name(true);
            if (!issuer) return std::unexpected(issuer.error());
            auto serial = cert.serial_number_bytes();
            if (!serial) return std::unexpected(serial.error());
            if (issuer->size() > detail::max_identifier || serial->size() > detail::max_identifier) {
                return std::unexpected(error{ssc::errc::limit_exceeded, "CMS issuer and serial"});
            }
        }
    }
    auto encoded = encode(data, recipients, id);
    if (!encoded) return std::unexpected(encoded.error());
    auto checked = detail::decode(*encoded);
    if (!checked) return std::unexpected(error{ssc::errc::provider_failure, checked.error().operation});
    if (checked->recipients.size() != recipients.size()) {
        return std::unexpected(error{ssc::errc::provider_failure, "CMS output profile"});
    }
    return encoded;
}

result<secure_buffer> decrypt(byte_view envelope, const x509::certificate_collection& identities)
{
    if (identities.size() > detail::max_identities) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS identities"});
    }
    auto message = detail::decode(envelope);
    if (!message) return std::unexpected(message.error());
    switch (identities.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::windows_decrypt(*message, identities);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_decrypt(envelope, *message, identities);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "CMS decryption"});
    }
}

}
