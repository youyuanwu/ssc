export module ssc.tests.tls_policy;
import std;
import ssc.tls;
import boost.ut;

namespace ssc::tests {

using namespace ssc::x509;
using namespace ssc::tls;
using namespace boost::ut;

static result<crypto::digest> key_pin(const certificate& cert)
{
    auto key = cert.public_key();
    if (!key) return std::unexpected(key.error());
    return key->spki_fingerprint(crypto::hash_algorithm::sha256);
}

// The transport negotiates a fresh pair and returns a way to send a record on that pair.
export template<class Binding, class Connect>
void check_reconnects(const certificate& first, const certificate& renewal, const certificate& root,
    const certificate& client, bool mutual, Connect connect)
{
    using credentials = certificate_provider<Binding>;
    using errors = ssl_policy_errors;
    using stage = validation_stage_status;
    auto ctx = provider_context::create(first.selected_provider()).value();
    auto inputs = [&](const certificate& identity, const certificate& anchor) {
        certificate_collection identities(ctx), roots(ctx);
        (void)identities.add(identity).value();
        (void)roots.add(certificate_loader::load(ctx, anchor.raw_data()).value()).value();
        return certificate_inputs{std::move(identities), {}, certificate_trust::create_for_x509_collection(std::move(roots))};
    };
    auto inbound = inputs(first, client);
    auto outbound = inputs(client, root);
    auto servers = credentials::create([&] { return inbound; }, role::server).value();
    auto clients = credentials::create([&] { return outbound; }, role::client).value();
    auto original = servers.current().value();
    auto trusted = clients.current().value();

    int client_calls = 0, server_calls = 0;
    ssl_client_authentication_options request{"service.test"};
    request.remote_certificate_validation_callback = [&](const peer_validation_context& peer) {
        ++client_calls;
        return peer.errors == errors::none;
    };
    ssl_server_authentication_options response{mutual};
    if (mutual) {
        response.remote_certificate_validation_callback = [&](const peer_validation_context& peer) {
            ++server_calls;
            return peer.errors == errors::none && peer.certificate &&
                std::ranges::equal(peer.certificate->raw_data(), client.raw_data());
        };
    }
    auto check = [&](const auto& c, const auto& s, const certificate& expected, stage callback = stage::passed) {
        auto peer = c.verify_remote_certificate().value();
        expect(peer.accepted && peer.errors == errors::none && peer.chain && peer.chain->trusted &&
            peer.stages.callback == callback && peer.certificate &&
            std::ranges::equal(peer.certificate->raw_data(), expected.raw_data())) << "server identity" << fatal;
        auto caller = s.verify_remote_certificate().value();
        if (mutual) {
            expect(caller.accepted && caller.errors == errors::none && caller.chain && caller.chain->trusted &&
                caller.stages.callback == callback && caller.certificate &&
                std::ranges::equal(caller.certificate->raw_data(), client.raw_data())) << "client identity" << fatal;
        } else {
            expect(caller.accepted && caller.errors == errors::remote_certificate_not_available &&
                !caller.certificate && !caller.chain) << "anonymous client" << fatal;
        }
    };
    auto c1 = trusted->credentials.begin_verification(request).value();
    auto s1 = original->credentials.begin_verification(response).value();
    auto send_first = connect(c1, s1, true);
    check(c1, s1, first);
    expect(client_calls == 1 && server_calls == int(mutual));

    auto pending_client = trusted->credentials.begin_verification(request).value();
    auto pending_server = original->credentials.begin_verification(response).value();
    (void)inbound.identities.add(renewal).value();
    expect(servers.refresh().value() == refresh_status::replaced);
    auto renewed = servers.current().value();
    auto c2 = trusted->credentials.begin_verification(request).value();
    auto s2 = renewed->credentials.begin_verification(response).value();
    auto send_renewal = connect(c2, s2, true);
    check(c2, s2, renewal);
    expect(client_calls == 2 && server_calls == 2 * int(mutual));

    // Reject the same trusted peer by callback alone, then by replacing trust alone.
    request.remote_certificate_validation_callback = [&](const peer_validation_context&) {
        ++client_calls;
        return false;
    };
    auto reject = [&](role rejecting, errors expected, stage callback) {
        auto outbound_snapshot = clients.current().value();
        auto inbound_snapshot = servers.current().value();
        auto c = outbound_snapshot->credentials.begin_verification(request).value();
        auto s = inbound_snapshot->credentials.begin_verification(response).value();
        connect(c, s, false);
        auto& verifier = rejecting == role::client ? c : s;
        const auto& presented = rejecting == role::client ? renewal : client;
        auto peer = verifier.verify_remote_certificate().value();
        expect(!peer.accepted && peer.errors == expected && peer.stages.callback == callback &&
            peer.chain && peer.chain->trusted == (expected == errors::none) && peer.certificate &&
            std::ranges::equal(peer.certificate->raw_data(), presented.raw_data()));
        expect(!verifier.verify_remote_certificate().value().accepted);
    };
    reject(role::client, errors::none, stage::failed);
    expect(client_calls == 3 && server_calls == 2 * int(mutual));
    request.remote_certificate_validation_callback = {};
    response.remote_certificate_validation_callback = {};
    auto empty = certificate_trust::create_for_x509_collection(certificate_collection(ctx));
    auto client_trust = std::exchange(outbound.trust, empty);
    expect(clients.refresh().value() == refresh_status::replaced);
    reject(role::client, errors::remote_certificate_chain_errors, stage::not_requested);
    auto server_trust = inbound.trust;
    if (mutual) {
        inbound.trust = empty;
        expect(servers.refresh().value() == refresh_status::replaced);
    }

    // Neither endpoint has negotiated yet. Both must still use the original identity, trust and callbacks.
    auto send_pending = connect(pending_client, pending_server, true);
    check(pending_client, pending_server, first);
    expect(client_calls == 4 && server_calls == 3 * int(mutual));
    expect(send_pending()) << "pending connection across rotation";

    outbound.trust = std::move(client_trust);
    expect(clients.refresh().value() == refresh_status::replaced);
    if (mutual) {
        reject(role::server, errors::remote_certificate_chain_errors, stage::not_requested);
        inbound.trust = std::move(server_trust);
        expect(servers.refresh().value() == refresh_status::replaced);
    }
    auto restored_client = clients.current().value();
    auto restored_server = servers.current().value();
    auto c3 = restored_client->credentials.begin_verification(request).value();
    auto s3 = restored_server->credentials.begin_verification(response).value();
    auto send_restored = connect(c3, s3, true);
    check(c3, s3, renewal, stage::not_requested);
    expect(send_restored()) << "fresh authentication after trust recovery";

    servers.withdraw().value();
    auto missing = servers.current();
    expect(!missing && missing.error().code == store_errc::not_found);
    check(c1, s1, first);
    check(c2, s2, renewal);
    expect(client_calls == 4 && server_calls == 3 * int(mutual)) << "cached decisions";
    expect(send_first()) << "original connection after withdrawal";
    expect(send_renewal()) << "renewed connection after withdrawal";
}

export void check_anchor_rollover(const crypto::private_key& rsa, const crypto::private_key& ec,
    bool (*trusts_anchor)(const certificate&, const chain_policy&),
    const std::function<peer_validation_result(const certificate&, ssl_client_authentication_options)>& verify)
{
    using namespace std::chrono;
    using errors = ssl_policy_errors;
    using stage = validation_stage_status;
    using enum crypto::signature_scheme;
    auto now = floor<seconds>(system_clock::now());
    auto issue = [&](const crypto::private_key& key, crypto::signature_scheme scheme, hours lifetime) {
        auto request = certificate_request::create("CN=service.test", key, scheme).value();
        request.add_extension(key_usage{key_usage_flags::digital_signature}, true).value();
        request.add_extension(enhanced_key_usage{{enhanced_key_usage::server_auth}}, false).value();
        request.add_extension(subject_alternative_name{{"service.test"}}, false).value();
        return request.create_self_signed(now - hours(1), now + lifetime).value();
    };
    auto original = issue(rsa, rsa_pkcs1_sha256, hours(1));
    auto renewed = issue(rsa, rsa_pkcs1_sha256, hours(2));
    auto rotated = issue(ec, ecdsa_p256_sha256, hours(2));
    auto ctx = provider_context::create(original.selected_provider()).value();
    auto options = [&](std::initializer_list<certificate> anchors) {
        ssl_client_authentication_options request{"service.test"};
        auto& policy = request.certificate_chain_policy.emplace(ctx);
        policy.trust_mode = chain_trust_mode::custom_root_trust;
        for (const auto& anchor : anchors) {
            (void)policy.custom_trust_store.add(certificate_loader::load(ctx, anchor.raw_data()).value()).value();
        }
        return request;
    };

    auto check = [&](const certificate& first, const certificate& second) {
        auto request = options({first, second});
        int accepted = 0;
        for (auto leaf : {&first, &second}) {
            const bool trusted = trusts_anchor(*leaf, *request.certificate_chain_policy);
            auto peer = verify(*leaf, request);
            accepted += peer.accepted;
            expect(peer.accepted == trusted && peer.chain && peer.chain->trusted == trusted &&
                peer.errors == (trusted ? errors::none : errors::remote_certificate_chain_errors) &&
                peer.chain->status == (trusted ? chain_status_flags::none : chain_status_flags::untrusted_root) &&
                peer.stages.name == stage::passed && peer.certificate &&
                std::ranges::equal(peer.certificate->raw_data(), leaf->raw_data()))
                << "same-subject anchor" << (leaf == &first ? 1 : 2) << "expected trust" << trusted;
        }
        expect(accepted == (original.selected_provider() == provider::cng ? 2 : 1)) << "same-subject trusted peers";
    };
    check(original, renewed);
    check(renewed, original);

    // A configured leaf key restricts an independently trusted peer; it never adds an anchor.
    auto pinned = [&](const certificate& anchor, std::vector<crypto::digest> allowed) {
        auto request = options({anchor});
        request.remote_certificate_validation_callback = [allowed = std::move(allowed)](const peer_validation_context& peer) -> result<bool> {
            if (peer.errors != errors::none || !peer.certificate) return false;
            return key_pin(*peer.certificate).transform([&](const auto& pin) { return std::ranges::contains(allowed, pin); });
        };
        return request;
    };
    auto old = key_pin(original).value();
    auto untrusted = verify(renewed, pinned(original, {old}));
    expect(!untrusted.accepted && untrusted.errors == errors::remote_certificate_chain_errors &&
        untrusted.chain && untrusted.chain->status == chain_status_flags::untrusted_root &&
        untrusted.stages.callback == stage::failed) << "same key without renewed trust";
    auto valid = pinned(renewed, {old});
    auto accepted = verify(renewed, valid);
    expect(accepted.accepted && accepted.stages.callback == stage::passed && accepted.certificate &&
        std::ranges::equal(accepted.certificate->raw_data(), renewed.raw_data())) << "same key after renewal";
    valid.target_host = "other.test";
    auto wrong = verify(renewed, valid);
    expect(!wrong.accepted && wrong.errors == errors::remote_certificate_name_mismatch) << "pin and wrong name";
    auto denied = verify(rotated, pinned(rotated, {old}));
    expect(!denied.accepted && denied.errors == errors::none && denied.stages.callback == stage::failed)
        << "valid new key outside the pin set";
    auto next = key_pin(rotated).value();
    expect(verify(rotated, pinned(rotated, {old, next})).accepted) << "overlapping pins";
    auto retired = verify(renewed, pinned(renewed, {next}));
    expect(!retired.accepted && retired.errors == errors::none && retired.stages.callback == stage::failed)
        << "retired pin";
}

// The store supplies an admission rule, not trust anchors or candidates for path building.
static result<remote_certificate_validation_callback> issuer_rule(const certificate_store& store, const by_subject& subject)
{
    auto snapshot = store.certificates();
    if (!snapshot) return std::unexpected(snapshot.error());
    auto matches = snapshot->find(subject);
    if (!matches) return std::unexpected(matches.error());
    std::vector<crypto::digest> pins;
    for (const auto& candidate : *matches) {
        auto pin = key_pin(candidate);
        if (!pin) return std::unexpected(pin.error());
        pins.push_back(std::move(*pin));
    }
    return [pins = std::move(pins)](const peer_validation_context& peer) -> result<bool> {
        if (peer.errors != ssl_policy_errors::none || !peer.chain || peer.chain->elements.size() < 2) return false;
        return key_pin(peer.chain->elements[1].cert).transform([&](const auto& pin) { return std::ranges::contains(pins, pin); });
    };
}

static void check_issuer_store(const certificate& leaf, const certificate& issuer, ssl_client_authentication_options options,
    const std::function<peer_validation_result(ssl_client_authentication_options)>& verify)
{
    using stage = validation_stage_status;
    auto ctx = provider_context::create(issuer.selected_provider()).value();
    auto store = certificate_store::open_memory(ctx).value();
    by_subject subject{issuer.subject_name().value()};
    auto candidate = [&](const distinguished_name& name, const crypto::private_key& key) {
        auto scheme = key.public_key().value().key_size().value() == 256 ?
            crypto::signature_scheme::ecdsa_p256_sha256 : crypto::signature_scheme::rsa_pkcs1_sha256;
        auto request = certificate_request::create(name, key, scheme).value();
        request.add_extension(basic_constraints{true}, true).value();
        request.add_extension(key_usage{key_usage_flags::key_cert_sign}, true).value();
        auto cert = request.create_self_signed(issuer.not_before().value(), issuer.not_after().value()).value();
        return certificate_loader::load(ctx, cert.raw_data()).value();
    };
    auto issuer_key = issuer.get_private_key().value();
    auto renewed = candidate(subject.name, issuer_key);
    auto rotated = candidate(subject.name, crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value());
    auto check = [&](const remote_certificate_validation_callback& rule, bool allowed, const char* label) {
        auto request = options;
        request.remote_certificate_validation_callback = rule;
        auto peer = verify(std::move(request));
        expect(peer.errors == ssl_policy_errors::none && peer.chain && peer.chain->trusted &&
            peer.chain->elements.size() == 3 &&
            std::ranges::equal(peer.chain->elements[0].cert.raw_data(), leaf.raw_data()) &&
            std::ranges::equal(peer.chain->elements[1].cert.raw_data(), issuer.raw_data())) << label;
        auto callback = !rule ? stage::not_requested : allowed ? stage::passed : stage::failed;
        expect(peer.accepted == allowed && peer.stages.callback == callback) << label;
    };

    check({}, true, "no issuer restriction");
    check(issuer_rule(store, subject).value(), false, "configured empty issuer set");
    store.add(candidate(leaf.subject_name().value(), issuer_key)).value();
    check(issuer_rule(store, subject).value(), false, "same key outside the configured subject");
    store.add(renewed).value();
    auto initial = issuer_rule(store, subject).value();
    check(initial, true, "different issuer certificate, same key");
    store.add(rotated).value();
    check(issuer_rule(store, subject).value(), true, "overlapping issuer keys");
    store.remove(renewed).value();
    check(issuer_rule(store, subject).value(), false, "retired issuer key");
    auto retained = std::move(store);
    auto failed = issuer_rule(store, subject);
    expect(!failed && failed.error().code == errc::invalid_state) << "store error is not an empty rule";
    retained.add(renewed).value();
    check(issuer_rule(retained, subject).value(), true, "issuer refresh after read failure");
    retained.remove(renewed).value();
    check(initial, true, "captured issuer rule survives store changes");

    options.remote_certificate_validation_callback = initial;
    options.certificate_chain_policy->custom_trust_store.clear();
    auto untrusted = verify(options);
    expect(!untrusted.accepted && untrusted.errors == ssl_policy_errors::remote_certificate_chain_errors &&
        untrusted.stages.callback == stage::failed) << "issuer key cannot supply missing trust";
}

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
    check_issuer_store(leaf, issuer, options, verify);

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
