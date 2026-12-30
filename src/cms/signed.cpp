import std;
import ssc.cms;
import ssc.cms.backend;
import ssc.crypto.keys;
import ssc.crypto.key_formats;
import ssc.x509.backend;

namespace ssc::cms {

static result<void> check_identifier(const detail::signed_data& message, const x509::certificate& cert)
{
    auto issuer = x509::detail::backend::native(cert).encoded_name(true);
    if (!issuer) return std::unexpected(issuer.error());
    auto serial = cert.serial_number_bytes();
    if (!serial) return std::unexpected(serial.error());
    if (!std::ranges::equal(*issuer, message.issuer) || !std::ranges::equal(*serial, message.serial)) {
        return std::unexpected(error{errc::invalid_signed_data, "CMS signer certificate mismatch"});
    }
    return {};
}

static result<bytes> encode_signed(byte_view data, const x509::certificate& cert,
    const crypto::private_key& key, signature_mode mode, crypto::signature_scheme scheme)
{
    switch (cert.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::windows_sign(data, cert, key, mode, scheme);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_sign(data, cert, key, mode, scheme);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "CMS signing"});
    }
}

result<bytes> sign(byte_view data, const x509::certificate& signer, signature_mode mode, crypto::signature_scheme scheme)
{
    if (data.empty() || (mode != signature_mode::attached && mode != signature_mode::detached)) {
        return std::unexpected(error{ssc::errc::invalid_argument, "CMS signing"});
    }
    if (data.size() > detail::max_plaintext || signer.raw_data().size() > x509::certificate_limits{}.max_der_bytes) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS signing"});
    }
    if (!crypto::detail::valid_scheme(scheme)) {
        return std::unexpected(error{crypto::key_errc::invalid_signature_scheme, "CMS signing"});
    }
    if (auto status = detail::check_identifier_size(signer); !status) return std::unexpected(status.error());
    auto usage = signer.get_extension<x509::key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage && !(*usage)->value.has(x509::key_usage_flags::digital_signature) &&
        !(*usage)->value.has(x509::key_usage_flags::non_repudiation)) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "CMS signing usage"});
    }
    auto key = signer.get_private_key();
    if (!key) return std::unexpected(key.error());
    auto impl = crypto::detail::private_key_impl::retain(*key);
    if (auto status = impl->check_scheme(scheme, "CMS signing"); !status) return std::unexpected(status.error());
    auto encoded = encode_signed(data, signer, *key, mode, scheme);
    if (!encoded) return std::unexpected(encoded.error());
    auto message = detail::decode_signed(*encoded);
    if (!message) return std::unexpected(error{ssc::errc::provider_failure, message.error().operation});
    if (message->scheme != scheme || message->content.has_value() != (mode == signature_mode::attached) ||
        (message->content && !std::ranges::equal(*message->content, data)) ||
        !std::ranges::equal(message->certificate, signer.raw_data())) {
        return std::unexpected(error{ssc::errc::provider_failure, "CMS SignedData output"});
    }
    if (auto status = check_identifier(*message, signer); !status) return std::unexpected(status.error());
    return encoded;
}

static result<signature_check> check(const provider_context& ctx, byte_view encoded, std::optional<byte_view> detached)
{
    if (detached && detached->size() > detail::max_plaintext) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS detached content"});
    }
    auto message = detail::decode_signed(encoded);
    if (!message) return std::unexpected(message.error());
    if (message->content.has_value() == detached.has_value()) {
        return std::unexpected(error{errc::invalid_signed_data, "CMS signature mode"});
    }
    auto signer = x509::certificate_loader::load(ctx, message->certificate);
    if (!signer) return std::unexpected(signer.error());
    if (auto status = check_identifier(*message, *signer); !status) return std::unexpected(status.error());
    auto key = signer->public_key();
    if (!key) return std::unexpected(key.error());
    if (crypto::detail::rsa_scheme(message->scheme)) {
        auto bits = key->key_size();
        if (!bits) return std::unexpected(bits.error());
        if (!crypto::detail::supported_rsa_bits(*bits)) {
            return std::unexpected(error{crypto::key_errc::invalid_key_size, "CMS RSA signer"});
        }
    }
    // Without signed attributes the signature covers the exact content octets.
    auto data = detached ? *detached : *message->content;
    auto valid = key->verify(message->scheme, data, message->signature);
    if (!valid) return std::unexpected(valid.error());
    signature_check result{*valid, std::move(*signer), message->scheme, {}};
    if (*valid && !detached) result.content.assign(data.begin(), data.end());
    return result;
}

result<signature_check> check_signature(const provider_context& ctx, byte_view message)
{
    return check(ctx, message, std::nullopt);
}

result<signature_check> check_detached_signature(const provider_context& ctx, byte_view message, byte_view content)
{
    return check(ctx, message, content);
}

}
