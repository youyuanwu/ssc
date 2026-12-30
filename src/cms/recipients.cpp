module ssc.cms.backend;
import std;
import ssc.crypto.keys;
import ssc.crypto.key_formats;
import ssc.x509.backend;

namespace ssc::cms::detail {

result<void> check_identifier_size(const x509::certificate& cert)
{
    auto issuer = x509::detail::backend::native(cert).encoded_name(true);
    if (!issuer) return std::unexpected(issuer.error());
    auto serial = cert.serial_number_bytes();
    if (!serial) return std::unexpected(serial.error());
    if (issuer->size() > max_identifier || serial->size() > max_identifier) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS issuer and serial"});
    }
    return {};
}

result<crypto::public_key> check_recipient(const x509::certificate& cert)
{
    auto key = cert.public_key();
    if (!key) return std::unexpected(key.error());
    if (key->algorithm() != crypto::detail::rsa_oid) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "CMS RSA recipient"});
    }
    auto bits = key->key_size();
    if (!bits) return std::unexpected(bits.error());
    if (!crypto::detail::supported_rsa_bits(*bits)) {
        return std::unexpected(error{crypto::key_errc::invalid_key_size, "CMS RSA recipient"});
    }
    auto usage = cert.get_extension<x509::key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage && !(*usage)->value.has(x509::key_usage_flags::key_encipherment)) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "CMS key encipherment usage"});
    }
    return key;
}

result<bytes> recipient_ski(const x509::certificate& cert)
{
    auto ski = cert.get_extension<x509::subject_key_identifier>();
    if (!ski) return std::unexpected(ski.error());
    if (!*ski) return std::unexpected(error{ssc::errc::invalid_argument, "missing CMS subject key identifier"});
    if ((*ski)->value.key_identifier.size() > max_identifier) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS subject key identifier"});
    }
    return std::move((*ski)->value.key_identifier);
}

static result<crypto::private_key> decryption_key(const x509::certificate& cert)
{
    auto pub = check_recipient(cert);
    if (!pub) return std::unexpected(pub.error());
    const auto& native = x509::detail::backend::native(cert);
    if (!native.has_native_key()) return cert.get_private_key();
    auto bits = pub->key_size();
    if (!bits) return std::unexpected(bits.error());
    return native.acquire_rsa_decryption_key(*bits, pub->export_subject_public_key_info());
}

struct identifiers {
    byte_view issuer;
    bytes serial, ski;

    bool matches(const recipient& entry) const
    {
        if (!entry.ski.empty()) return std::ranges::equal(ski, entry.ski);
        return std::ranges::equal(issuer, entry.issuer) && std::ranges::equal(serial, entry.serial);
    }
};

result<secure_buffer> try_identities(const envelope& message, const x509::certificate_collection& identities,
    const decrypt_recipient& decrypt)
{
    const auto has_ski = std::ranges::any_of(message.recipients, [](auto& r) { return !r.ski.empty(); });
    const auto has_issuer = std::ranges::any_of(message.recipients, [](auto& r) { return !r.issuer.empty(); });
    std::size_t attempts = 0;
    std::optional<error> lookup_error, key_error;
    for (const auto& cert : identities) {
        if (!cert.has_private_key()) continue;
        identifiers ids;
        if (has_issuer) {
            auto name = x509::detail::backend::native(cert).encoded_name(true);
            auto number = cert.serial_number_bytes();
            if (name && number) {
                ids.issuer = *name;
                ids.serial = std::move(*number);
            } else if (!lookup_error) {
                lookup_error = !name ? name.error() : number.error();
            }
        }
        if (has_ski) {
            // An unreadable SKI must not hide a valid issuer/serial match.
            auto id = cert.get_extension<x509::subject_key_identifier>();
            if (!id) {
                if (!lookup_error) lookup_error = id.error();
            } else if (*id) {
                ids.ski = std::move((*id)->value.key_identifier);
            }
        }
        std::optional<crypto::private_key> key;
        for (std::size_t i = 0; i < message.recipients.size(); ++i) {
            const auto& entry = message.recipients[i];
            if (!ids.matches(entry)) continue;
            if (++attempts > max_recipients) {
                return std::unexpected(error{ssc::errc::limit_exceeded, "CMS key attempts"});
            }
            if (!key) {
                auto acquired = decryption_key(cert);
                if (!acquired) {
                    if (!key_error) key_error = acquired.error();
                    break;
                }
                key.emplace(std::move(*acquired));
            }
            if (entry.encrypted_key.size() != crypto::detail::private_key_impl::retain(*key)->bits / 8) continue;
            auto plain = decrypt(*key, i);
            if (!plain) {
                if (plain.error().code == crypto::key_errc::key_decryption_failed) continue;
                if (plain.error().code != ssc::errc::provider_failure) return std::unexpected(plain.error());
                if (!key_error) key_error = plain.error();
                break;
            }
            if (plain->bytes().size() > max_plaintext) {
                return std::unexpected(error{ssc::errc::limit_exceeded, "CMS plaintext"});
            }
            return plain;
        }
    }
    if (key_error) return std::unexpected(*key_error);
    if (attempts) return std::unexpected(error{errc::decryption_failed, "CMS decryption"});
    if (lookup_error) return std::unexpected(*lookup_error);
    return std::unexpected(error{errc::recipient_not_found, "CMS recipient"});
}

}
