import std;
import ssc.tls;

namespace ssc::tls {

bool certificate_context::same_material(const certificate_context& other) const
{
    auto same = [](const x509::certificate& a, const x509::certificate& b) {
        return std::ranges::equal(a.raw_data(), b.raw_data());
    };
    return same(target_, other.target_) && target_.source_path() == other.target_.source_path() &&
        std::ranges::equal(intermediates_, other.intermediates_, same) &&
        trust_.has_value() == other.trust_.has_value() &&
        (!trust_ || std::ranges::equal(*trust_, *other.trust_, same));
}

certificate_trust certificate_trust::create_for_x509_collection(x509::certificate_collection certificates)
{
    return certificate_trust(std::move(certificates));
}

result<certificate_trust> certificate_trust::create_for_x509_store(const x509::certificate_store& store)
{
    return store.certificates().transform(create_for_x509_collection);
}

result<certificate_context> certificate_context::create(const x509::certificate& target,
    x509::certificate_collection additional_certificates, bool offline, std::optional<certificate_trust> trust)
{
    if (!offline) return std::unexpected(error{errc::not_supported, "online TLS certificate context"});
    return build(target, std::move(additional_certificates), std::move(trust), std::nullopt);
}

result<certificate_context> certificate_context::build(const x509::certificate& target,
    x509::certificate_collection additional_certificates, std::optional<certificate_trust> trust,
    std::optional<role> usage, std::optional<std::chrono::sys_seconds> verification_time)
{
    if (!target.has_private_key()) return std::unexpected(error{crypto::key_errc::key_not_found, "TLS target"});

    x509::chain_policy policy;
    policy.verification_time = verification_time;
    if (usage) {
        using eku = x509::enhanced_key_usage;
        policy.application_policy = {*usage == role::client ? eku::client_auth : eku::server_auth};
    }
    policy.extra_store = std::move(additional_certificates);
    if (trust && !trust->certificates_.empty()) {
        policy.trust_mode = x509::chain_trust_mode::custom_root_trust;
        policy.custom_trust_store = std::move(trust->certificates_);
    }
    auto path = x509::chain::build(target, policy);
    if (!path) return std::unexpected(path.error());
    if (usage) {
        using enum x509::chain_status_flags;
        if ((path->status & (invalid_extension | invalid_policy_constraints)) != none) {
            return std::unexpected(error{x509::certificate_errc::invalid_extension, "TLS application policy"});
        }
        if ((path->status & not_valid_for_usage) != none) {
            return std::unexpected(error{crypto::key_errc::incompatible_key, "TLS certificate purpose"});
        }
    }

    // Like SslStreamCertificateContext, use the selected path even when untrusted.
    // Schannel keeps the root. A partial OpenSSL path ends in an issuer, not a root.
    certificate_context context(target);
    // An explicit empty trust list still replaces system roots for peer verification.
    if (trust) context.trust_ = std::move(policy.custom_trust_store);
    auto issuers = std::span(path->elements).subspan(1);
    if (!issuers.empty() && (path->status & x509::chain_status_flags::partial_chain) == x509::chain_status_flags::none) {
        if (target.selected_provider() == provider::openssl) issuers = issuers.first(issuers.size() - 1);
        else context.includes_root_ = true;
    }
    context.intermediates_.reserve(issuers.size());
    for (auto& issuer : issuers) context.intermediates_.push_back(std::move(issuer.cert));
    return context;
}

}
