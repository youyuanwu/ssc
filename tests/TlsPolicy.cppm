export module ssc.tests.tls_policy;
import std;
import ssc.tls;
import boost.ut;

namespace ssc::tests {

using namespace ssc::x509;
using namespace ssc::tls;
using namespace boost::ut;

// Consumer policies, not provider defaults. Both transports present the same two DNS names.
export void check_peer_policies(const certificate& leaf, const certificate& issuer, const certificate& root,
    const std::function<peer_validation_result(ssl_client_authentication_options)>& verify)
{
    using stage = validation_stage_status;
    auto ctx = provider_context::create(leaf.selected_provider()).value();
    ssl_client_authentication_options options{"service.test"};
    auto& policy = options.certificate_chain_policy.emplace(ctx);
    policy.trust_mode = chain_trust_mode::custom_root_trust;
    // Verify while the issuer was valid, then switch to real time for the expiry case.
    policy.verification_time = issuer.not_after().value() - std::chrono::minutes(5);
    auto anchor = certificate_loader::load(ctx, root.raw_data()).value();
    (void)policy.custom_trust_store.add(anchor).value();
    (void)policy.extra_store.add(certificate_loader::load(ctx, issuer.raw_data()).value()).value();

    struct rule { std::string name; crypto::digest issuer; };
    auto check = [&](rule primary, rule alternate, std::vector<std::size_t> matches, bool allowed) {
        auto paired = options;
        paired.target_host = primary.name;
        paired.additional_target_hosts = {alternate.name};
        paired.remote_certificate_validation_callback =
            [rules = std::array{primary, alternate}](const peer_validation_context& peer) -> result<bool> {
                if (peer.errors != ssl_policy_errors::none || !peer.chain || peer.chain->elements.size() < 2) return false;
                auto pin = peer.chain->elements[1].cert.fingerprint(crypto::hash_algorithm::sha256);
                if (!pin) return std::unexpected(pin.error());
                return std::ranges::any_of(peer.matched_target_indices, [&](auto i) { return rules.at(i).issuer == *pin; });
            };
        auto peer = verify(std::move(paired));
        expect(peer.matched_target_indices == matches) << "matching targets" << primary.name << alternate.name;
        expect(peer.errors == ssl_policy_errors::none && peer.chain && peer.chain->trusted) << "name rule path";
        expect(peer.accepted == allowed && peer.stages.callback == (allowed ? stage::passed : stage::failed))
            << "issuer decision" << primary.name << alternate.name;
    };
    // The root is trusted and present in the chain, but is not the immediate issuer.
    rule old{"service.test", root.fingerprint(crypto::hash_algorithm::sha256).value()};
    rule renewal{"renewal.test", issuer.fingerprint(crypto::hash_algorithm::sha256).value()};
    rule unrelated{"other.test", renewal.issuer};
    check(old, unrelated, {0}, false);
    check(unrelated, old, {1}, false);
    check(old, renewal, {0, 1}, true);
    check(renewal, old, {0, 1}, true);
    check(unrelated, renewal, {1}, true);

    auto pinned = [](bytes expected, bool require_chain) {
        return [expected = std::move(expected), require_chain](const peer_validation_context& peer) -> result<bool> {
            if (!peer.certificate || !peer.chain) return false;
            auto thumbprint = peer.certificate->legacy_sha1_thumbprint();
            if (!thumbprint) return std::unexpected(thumbprint.error());
            if (*thumbprint != expected) return false;
            if (peer.errors == ssl_policy_errors::none) return true;
            return !require_chain && peer.errors == ssl_policy_errors::remote_certificate_chain_errors &&
                peer.chain->status == chain_status_flags::untrusted_root;
        };
    };
    auto thumbprint = leaf.legacy_sha1_thumbprint().value();
    auto untrusted = options;
    auto& chain = *untrusted.certificate_chain_policy;
    chain.custom_trust_store.clear();
    (void)chain.extra_store.add(anchor).value();
    untrusted.remote_certificate_validation_callback = pinned(thumbprint, true);
    expect(!verify(untrusted).accepted) << "matching thumbprint with chain required";
    untrusted.remote_certificate_validation_callback = pinned(thumbprint, false);
    auto exception = verify(untrusted);
    expect(exception.accepted && exception.chain && !exception.chain->trusted) << "isolated root exception";
    expect(exception.errors == ssl_policy_errors::remote_certificate_chain_errors && exception.stages.path == stage::failed)
        << "retained root error";
    untrusted.target_host = "other.test";
    auto mismatch = verify(untrusted);
    expect(!mismatch.accepted && mismatch.stages.name == stage::failed) << "pinned leaf with wrong name";
    untrusted.target_host = "service.test";
    untrusted.remote_certificate_validation_callback = pinned(issuer.legacy_sha1_thumbprint().value(), false);
    expect(!verify(untrusted).accepted) << "issuer thumbprint cannot identify the leaf";

    policy.revocation_mode = revocation_mode::offline;
    policy.revocation_flag = revocation_flag::end_certificate_only;
    auto offline = [](bool confirmed_outage) {
        return [confirmed_outage](const peer_validation_context& peer) {
            if (!peer.certificate || !peer.chain) return false;
            if (peer.errors == ssl_policy_errors::none) return true;
            if (!confirmed_outage || peer.errors != ssl_policy_errors::remote_certificate_chain_errors ||
                peer.stages.path != stage::passed || peer.stages.purpose != stage::passed ||
                peer.stages.name != stage::passed || peer.stages.revocation != stage::failed) return false;
            const auto& evidence = peer.chain->elements.front().revocation;
            return evidence.status == revocation_status::unknown && evidence.failure == revocation_failure::missing_evidence;
        };
    };
    options.remote_certificate_validation_callback = offline(false);
    expect(!verify(options).accepted) << "missing evidence alone";
    options.remote_certificate_validation_callback = offline(true);
    auto missing = verify(options);
    expect(missing.accepted && missing.chain && !missing.chain->trusted && missing.stages.revocation == stage::failed)
        << "confirmed outage";
    options.target_host = "other.test";
    auto wrong = verify(options);
    expect(!wrong.accepted && wrong.stages.name == stage::failed && wrong.stages.revocation == stage::failed)
        << "outage and name mismatch";
    options.target_host = "service.test";
    const auto at = *policy.verification_time;
    const auto scheme = issuer.public_key().value().key_size().value() == 256 ?
        crypto::signature_scheme::ecdsa_p256_sha256 : crypto::signature_scheme::rsa_pkcs1_sha256;
    certificate_revocation_list_builder builder;
    policy.crls = {builder.build(issuer, 1, at + std::chrono::minutes(1), scheme, at).value()};
    auto good = verify(options);
    expect(good.accepted && good.chain && good.chain->trusted && good.stages.revocation == stage::passed) << "fresh CRL";
    policy.crls = {builder.build(issuer, 2, at - std::chrono::minutes(1), scheme, at - std::chrono::minutes(2)).value()};
    auto stale = verify(options);
    expect(!stale.accepted && stale.chain && stale.chain->elements.front().revocation.failure == revocation_failure::stale)
        << "stale CRL";
    builder.add_entry(leaf, at).value();
    policy.crls = {builder.build(issuer, 3, at + std::chrono::minutes(1), scheme, at).value()};
    auto revoked = verify(options);
    expect(!revoked.accepted && revoked.chain && revoked.stages.path == stage::passed &&
        revoked.chain->elements.front().revocation.status == revocation_status::revoked) << "revoked leaf";
    policy.crls.clear();
    policy.verification_time.reset();
    auto expired = verify(options);
    expect(!expired.accepted && expired.stages.path == stage::failed && expired.stages.revocation == stage::failed)
        << "outage and expiry";
    expect(expired.chain && (expired.chain->elements.at(1).status & chain_status_flags::not_time_valid) != chain_status_flags::none)
        << "expired intermediate";
}

}
