#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

import std;
import ssc.tls.openssl;
import ssc.tests.openssl_anchors;
import ssc.tests.tls_policy;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
using tls::openssl::binding;
using tls::ssl_client_authentication_options;
using tls::ssl_server_authentication_options;
using tls::ssl_policy_errors;
using stage = tls::validation_stage_status;
using tls::role;
using credentials = tls::certificate_provider<binding>;

static_assert(!std::is_copy_constructible_v<binding> && std::is_nothrow_move_constructible_v<binding>);

static bytes encode(X509* cert)
{
    if (!cert) throw std::runtime_error("Missing peer certificate");
    int size = i2d_X509(cert, nullptr);
    if (size <= 0) throw std::runtime_error("X509 size");
    bytes der(size);
    auto out = reinterpret_cast<unsigned char*>(der.data());
    if (i2d_X509(cert, &out) != size) throw std::runtime_error("X509 encoding");
    return der;
}

struct authority {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"), EVP_PKEY_free};
    std::unique_ptr<X509, decltype(&X509_free)> cert{X509_new(), X509_free};

    explicit authority(const char* name, const authority* parent = nullptr, const char* purpose = nullptr,
        long expires_in_seconds = 86400)
    {
        std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> subject(X509_NAME_new(), X509_NAME_free);
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ca(
            X509V3_EXT_nconf_nid(nullptr, nullptr, NID_basic_constraints, "critical,CA:TRUE"), X509_EXTENSION_free);
        if (!key || !cert || !subject || !ca || X509_set_version(cert.get(), 2) != 1 ||
            ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), parent ? 2 : 1) != 1 ||
            !X509_gmtime_adj(X509_getm_notBefore(cert.get()), -3600) ||
            !X509_gmtime_adj(X509_getm_notAfter(cert.get()), expires_in_seconds) ||
            X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC,
                reinterpret_cast<const unsigned char*>(name), -1, -1, 0) != 1 ||
            X509_set_subject_name(cert.get(), subject.get()) != 1 ||
            X509_set_pubkey(cert.get(), key.get()) != 1 || X509_add_ext(cert.get(), ca.get(), -1) != 1) {
            throw std::runtime_error("Test CA creation");
        }
        if (purpose) {
            std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> eku(
                X509V3_EXT_nconf_nid(nullptr, nullptr, NID_ext_key_usage, purpose), X509_EXTENSION_free);
            if (!eku || X509_add_ext(cert.get(), eku.get(), -1) != 1) throw std::runtime_error("Test CA purpose");
        }
        (parent ? parent : this)->sign(cert.get());
    }

    void sign(X509* subject) const
    {
        if (X509_set_issuer_name(subject, X509_get_subject_name(cert.get())) != 1 ||
            X509_sign(subject, key.get(), EVP_sha256()) <= 0) throw std::runtime_error("Test CA signing");
    }

    certificate crl_signer(const provider_context& ctx) const
    {
        // Import only this in-memory test CA key for SSC's CRL builder.
        int size = i2d_PrivateKey(key.get(), nullptr);
        if (size <= 0) throw std::runtime_error("Test CA key size");
        secure_buffer encoded(size);
        auto out = reinterpret_cast<unsigned char*>(encoded.bytes().data());
        if (i2d_PrivateKey(key.get(), &out) != size) throw std::runtime_error("Test CA key encoding");
        auto signer = crypto::private_key::import_unencrypted_der(ctx, crypto::private_key_format::ec_sec1,
            encoded.bytes()).value();
        return certificate_loader::load(ctx, encode(cert.get())).value().copy_with_private_key(signer).value();
    }
};

static certificate issue(const provider_context& ctx, role usage, const authority* issuer = nullptr,
    const char* purpose = nullptr, key_usage_flags flags = key_usage_flags::digital_signature,
    std::chrono::hours lifetime = std::chrono::hours(1), subject_alternative_name san = {{"service.test"}})
{
    using namespace std::chrono;
    auto server = usage == role::server;
    auto key = server ? crypto::private_key::generate_rsa(ctx, 2048).value()
                      : crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
    auto scheme = server ? crypto::signature_scheme::rsa_pkcs1_sha256 : crypto::signature_scheme::ecdsa_p256_sha256;
    auto request = certificate_request::create("CN=service.test", key, scheme).value();
    request.add_extension(key_usage{flags}, true).value();
    if (!purpose) purpose = server ? enhanced_key_usage::server_auth : enhanced_key_usage::client_auth;
    request.add_extension(enhanced_key_usage{{purpose}}, false).value();
    request.add_extension(san, false).value();
    auto now = floor<seconds>(system_clock::now());
    auto identity = request.create_self_signed(now - hours(1), now + lifetime).value();
    if (!issuer) return identity;

    // Reissue only the public certificate. The SSC key never leaves its provider.
    auto cursor = reinterpret_cast<const unsigned char*>(identity.raw_data().data());
    std::unique_ptr<X509, decltype(&X509_free)> leaf(
        d2i_X509(nullptr, &cursor, static_cast<long>(identity.raw_data().size())), X509_free);
    if (!leaf) throw std::runtime_error("Decode leaf");
    issuer->sign(leaf.get());
    return certificate_loader::load(ctx, encode(leaf.get())).value().copy_with_private_key(key).value();
}

struct connection {
    using session = std::unique_ptr<SSL, decltype(&SSL_free)>;
    session client, server;

    connection(const binding& outbound, const binding& inbound, const char* host, bool mutual)
        : client(SSL_new(outbound.native_handle()), SSL_free), server(SSL_new(inbound.native_handle()), SSL_free)
    {
        if (!client || !server || X509_VERIFY_PARAM_set1_host(SSL_get0_param(client.get()), host, 0) != 1)
            throw std::runtime_error("TLS connection setup");
        SSL_set_connect_state(client.get());
        SSL_set_accept_state(server.get());
        if (mutual) SSL_set_verify(server.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
    }

    bool handshake() { return negotiate(client.get(), server.get()); }

    static bool negotiate(SSL* client, SSL* server)
    {
        BIO *left = nullptr, *right = nullptr;
        if (BIO_new_bio_pair(&left, 0, &right, 0) != 1) throw std::runtime_error("TLS memory BIO");
        SSL_set_bio(client, left, left);
        SSL_set_bio(server, right, right);
        for (int i = 0; i < 32; ++i) {
            for (auto ssl : {client, server}) {
                if (SSL_is_init_finished(ssl)) continue;
                ERR_clear_error();
                int rc = SSL_do_handshake(ssl);
                if (rc == 1) continue;
                int reason = SSL_get_error(ssl, rc);
                if (reason != SSL_ERROR_WANT_READ && reason != SSL_ERROR_WANT_WRITE) {
                    ERR_clear_error();
                    return false;
                }
            }
            if (SSL_is_init_finished(client) && SSL_is_init_finished(server)) return true;
        }
        throw std::runtime_error("TLS handshake stalled");
    }
};

int main()
{
    using namespace boost::ut;
    auto ctx = provider_context::create(provider::openssl).value();

    "verification_context_freezes_policy_and_retains_the_negotiated_path"_test = [&] {
        authority root("SSC Verification Root");
        authority issuer("SSC Verification Issuer", &root);
        auto leaf = issue(ctx, role::server, &issuer);
        auto anchor = certificate_loader::load(ctx, encode(root.cert.get())).value();
        auto intermediate = certificate_loader::load(ctx, encode(issuer.cert.get())).value();
        certificate_collection roots(ctx);
        roots.add_range(std::array{anchor, intermediate}).value();
        auto trust = tls::certificate_trust::create_for_x509_collection(roots);
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client), {}, true, trust).value(),
            role::client).value();
        auto server = binding::prepare(tls::certificate_context::create(leaf).value(), role::server).value();
        ssl_client_authentication_options options{"service.test"};
        int calls = 0;
        options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) -> result<bool> {
            ++calls;
            return peer.errors == ssl_policy_errors::none && peer.chain && peer.chain->trusted &&
                peer.chain->elements.size() == 3 && peer.certificate && !peer.certificate->has_private_key() &&
                std::ranges::equal(peer.certificate->raw_data(), leaf.raw_data());
        };
        auto original = client.begin_verification(options).value();
        auto early = original.verify_remote_certificate();
        expect(!early && early.error().code == errc::invalid_state);
        options.target_host = "other.test";
        auto wrong = client.begin_verification(options).value();
        auto rejected = server.begin_verification(ssl_server_authentication_options{}).value();
        expect(!connection::negotiate(wrong.native_handle(), rejected.native_handle()));
        auto mismatch = wrong.verify_remote_certificate().value();
        expect(!mismatch.accepted && mismatch.errors == ssl_policy_errors::remote_certificate_name_mismatch);
        expect(mismatch.stages.name == stage::failed && mismatch.stages.callback == stage::failed && calls == 1);
        expect(mismatch.chain && mismatch.chain->trusted && mismatch.stages.path == stage::passed);
        auto saved = [&] {
            auto moved = std::move(original);
            auto inbound = server.begin_verification(ssl_server_authentication_options{}).value();
            expect(connection::negotiate(moved.native_handle(), inbound.native_handle())) << fatal;
            auto absent = inbound.verify_remote_certificate().value();
            expect(absent.accepted && !absent.certificate && !absent.chain &&
                absent.errors == ssl_policy_errors::remote_certificate_not_available);
            expect(moved.verify_remote_certificate().value().accepted);
            return moved.verify_remote_certificate().value();
        }();
        expect(calls == 2 && saved.accepted && saved.errors == ssl_policy_errors::none);
        expect(saved.stages.path == stage::passed && saved.stages.purpose == stage::passed &&
            saved.stages.name == stage::passed && saved.stages.callback == stage::passed &&
            saved.stages.revocation == stage::not_requested);
        expect(saved.chain && saved.chain->trusted && saved.chain->elements.size() == 3u &&
            std::ranges::equal(saved.chain->elements[1].cert.raw_data(), intermediate.raw_data()));

        options.target_host = "service.test";
        auto& policy = options.certificate_chain_policy.emplace(ctx);
        policy.trust_mode = chain_trust_mode::custom_root_trust;
        (void)policy.custom_trust_store.add(anchor).value();
        auto attempt = [&] {
            auto outbound = client.begin_verification(options).value();
            auto inbound = server.begin_verification(ssl_server_authentication_options{}).value();
            auto ok = connection::negotiate(outbound.native_handle(), inbound.native_handle());
            auto decision = outbound.verify_remote_certificate().value();
            expect(ok == decision.accepted);
            return decision;
        };
        auto missing = attempt();
        expect(!missing.accepted && missing.stages.path == stage::failed && missing.stages.name == stage::passed);
        expect(missing.errors == ssl_policy_errors::remote_certificate_chain_errors && calls == 3);
        (void)policy.extra_store.add(intermediate).value();
        expect(attempt().accepted && calls == 4);
        policy.verification_time = leaf.not_after().value() + std::chrono::seconds(1);
        auto expired = attempt();
        expect(!expired.accepted && expired.chain && expired.stages.path == stage::failed &&
            (expired.chain->status & chain_status_flags::not_time_valid) != chain_status_flags::none);
        policy.verification_time.reset();
        policy.application_policy = {enhanced_key_usage::client_auth};
        auto denied = attempt();
        expect(!denied.accepted && denied.stages.purpose == stage::failed && calls == 6);
        policy.application_policy.clear();
        policy.revocation_mode = revocation_mode::offline;
        auto unknown = attempt();
        expect(!unknown.accepted && unknown.stages.revocation == stage::failed && calls == 7);
        expect(unknown.chain && unknown.chain->elements.front().revocation.status == revocation_status::unknown);
        policy.trust_mode = chain_trust_mode::system;
        auto invalid = client.begin_verification(options);
        expect(!invalid && invalid.error().code == errc::invalid_argument);
    };

    "final_policy_sees_failed_trust_and_name_without_erasing_either"_test = [&] {
        auto leaf = issue(ctx, role::server);
        auto server = binding::prepare(tls::certificate_context::create(leaf).value(), role::server).value();
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client)).value(), role::client).value();
        const auto both = ssl_policy_errors::remote_certificate_name_mismatch | ssl_policy_errors::remote_certificate_chain_errors;
        for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            ssl_client_authentication_options options{"wrong.test"};
            options.certificate_chain_policy.emplace(ctx).trust_mode = chain_trust_mode::custom_root_trust;
            int calls = 0;
            for (bool override_errors : {false, true}) {
                if (override_errors) {
                    options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
                        ++calls;
                        return peer.errors == both && peer.chain && !peer.chain->trusted && peer.certificate &&
                            peer.chain->status == chain_status_flags::untrusted_root &&
                            std::ranges::equal(peer.certificate->raw_data(), leaf.raw_data()) &&
                            peer.stages.name == stage::failed && peer.stages.path == stage::failed &&
                            peer.stages.callback == stage::incomplete && peer.matched_target_indices.empty();
                    };
                }
                auto c = client.begin_verification(options).value();
                auto s = server.begin_verification(ssl_server_authentication_options{}).value();
                expect(SSL_set_min_proto_version(c.native_handle(), version) == 1 &&
                    SSL_set_max_proto_version(c.native_handle(), version) == 1) << fatal;
                expect(connection::negotiate(c.native_handle(), s.native_handle()) == override_errors);
                auto result = c.verify_remote_certificate().value();
                expect(result.accepted == override_errors && result.errors == both);
                expect(result.chain && !result.chain->trusted && result.chain->native_status != X509_V_OK);
                expect(SSL_get_verify_result(c.native_handle()) == result.chain->native_status);
                expect(c.verify_remote_certificate().value().accepted == override_errors);
            }
            expect(calls == 1);
            // The same exception must not accept a certificate outside its validity period.
            for (auto at : {leaf.not_before().value() - std::chrono::seconds(1),
                            leaf.not_after().value() + std::chrono::seconds(1)}) {
                options.certificate_chain_policy->verification_time = at;
                auto c = client.begin_verification(options).value();
                auto s = server.begin_verification(ssl_server_authentication_options{}).value();
                expect(SSL_set_min_proto_version(c.native_handle(), version) == 1 &&
                    SSL_set_max_proto_version(c.native_handle(), version) == 1) << fatal;
                expect(!connection::negotiate(c.native_handle(), s.native_handle()));
                auto result = c.verify_remote_certificate().value();
                const auto combined = chain_status_flags::untrusted_root | chain_status_flags::not_time_valid;
                expect(result.errors == both && result.stages.callback == stage::failed);
                expect(result.chain && result.chain->status == combined && result.chain->elements.front().status == combined);
                expect(SSL_get_verify_result(c.native_handle()) == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT);
            }
            expect(calls == 3);
        }
    };

    "verification_context_matches_ip_sans_not_numeric_dns_names"_test = [&] {
        using namespace std::chrono;
        auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
        auto req = certificate_request::create("CN=service.test", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
        subject_alternative_name names;
        names.dns_names.emplace_back("192.0.2.2");
        names.dns_names.emplace_back("service.test");
        names.ip_addresses.push_back({std::byte{192}, std::byte{}, std::byte{2}, std::byte{1}});
        req.add_extension(names, false).value();
        auto now = floor<seconds>(system_clock::now());
        auto cert = req.create_self_signed(now - hours(1), now + hours(1)).value();
        certificate_collection roots(ctx);
        (void)roots.add(cert).value();
        auto trust = tls::certificate_trust::create_for_x509_collection(roots);
        auto context = tls::certificate_context::create(cert, {}, true, trust).value();
        auto client = binding::prepare(context, role::client).value();
        auto server = binding::prepare(context, role::server).value();
        for (auto [host, matches] : {std::pair{"192.0.2.1", true}, std::pair{"192.0.2.2", false},
                 std::pair{"192.0.2.1.", true}, std::pair{"192.0.2.2.", false}}) {
            auto c = client.begin_verification(ssl_client_authentication_options{host}).value();
            auto s = server.begin_verification(ssl_server_authentication_options{}).value();
            expect(connection::negotiate(c.native_handle(), s.native_handle()) == matches);
            auto decision = c.verify_remote_certificate().value();
            expect(decision.accepted == matches && decision.stages.name == (matches ? stage::passed : stage::failed));
        }
        ssl_client_authentication_options options{"wrong.test"};
        options.additional_target_hosts = {"192.0.2.1", "192.0.2.2", "service.test."};
        const std::vector<std::size_t> expected{1, 3};
        options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
            return peer.errors == ssl_policy_errors::none && std::ranges::equal(peer.matched_target_indices, expected);
        };
        auto c = client.begin_verification(options).value();
        auto s = server.begin_verification(ssl_server_authentication_options{}).value();
        expect(connection::negotiate(c.native_handle(), s.native_handle()));
        expect(c.verify_remote_certificate().value().matched_target_indices == expected);
        options.additional_target_hosts.push_back("");
        expect(!client.begin_verification(options));
    };

    "consumer_policies_use_the_negotiated_openssl_peer_and_chain"_test = [&] {
        authority root("SSC Rollover Root");
        authority issuer("SSC Rollover Issuer", &root, nullptr, -600);
        auto anchor = certificate_loader::load(ctx, encode(root.cert.get())).value();
        auto intermediate = issuer.crl_signer(ctx);
        certificate_collection roots(ctx);
        (void)roots.add(anchor).value();
        auto trust = tls::certificate_trust::create_for_x509_collection(roots);
        auto leaf = issue(ctx, role::server, &issuer, nullptr, key_usage_flags::digital_signature,
            std::chrono::hours(1), {{"service.test", "renewal.test"}});
        auto server = binding::prepare(tls::certificate_context::create(leaf, {}, true, trust).value(), role::server).value();
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client), {}, true, trust).value(),
            role::client).value();

        tests::check_peer_policies(leaf, intermediate, anchor, [&](ssl_client_authentication_options options) {
            auto c = client.begin_verification(std::move(options)).value();
            auto s = server.begin_verification(ssl_server_authentication_options{}).value();
            bool connected = connection::negotiate(c.native_handle(), s.native_handle());
            auto peer = c.verify_remote_certificate().value();
            expect(connected == peer.accepted);
            return peer;
        });
    };

    "self_signed_anchor_rollover_and_leaf_key_pins"_test = [&] {
        auto rsa = crypto::private_key::generate_rsa(ctx, 2048).value();
        auto ec = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
        auto empty = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client), {}, true, empty).value(),
            role::client).value();
        for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            tests::check_anchor_rollover(rsa, ec, tests::openssl_trusts_anchor, [&](const certificate& leaf, ssl_client_authentication_options options) {
                auto server = binding::prepare(tls::certificate_context::create(leaf, {}, true, empty).value(), role::server).value();
                auto c = client.begin_verification(std::move(options)).value();
                auto s = server.begin_verification(ssl_server_authentication_options{}).value();
                auto ssl = c.native_handle();
                expect(SSL_set_min_proto_version(ssl, version) == 1 && SSL_set_max_proto_version(ssl, version) == 1) << fatal;
                bool connected = connection::negotiate(ssl, s.native_handle());
                auto peer = c.verify_remote_certificate().value();
                expect(connected == peer.accepted);
                return peer;
            });
        }
    };

    "verification_context_uses_the_cn_only_in_the_absence_of_dns_names"_test = [&] {
        using namespace std::chrono;
        auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
        auto now = floor<seconds>(system_clock::now());
        auto check = [&](const subject_alternative_name* san, bool expected) {
            auto request = certificate_request::create("CN=service.test", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
            if (san) request.add_extension(*san, false).value();
            auto cert = request.create_self_signed(now - hours(1), now + hours(1)).value();
            certificate_collection roots(ctx);
            (void)roots.add(cert).value();
            auto context = tls::certificate_context::create(cert, {}, true,
                tls::certificate_trust::create_for_x509_collection(roots)).value();
            auto client = binding::prepare(context, role::client).value();
            auto server = binding::prepare(context, role::server).value();
            auto c = client.begin_verification(ssl_client_authentication_options{"service.test"}).value();
            auto s = server.begin_verification(ssl_server_authentication_options{}).value();
            expect(connection::negotiate(c.native_handle(), s.native_handle()) == expected);
            auto decision = c.verify_remote_certificate().value();
            expect(decision.accepted == expected && decision.stages.name == (expected ? stage::passed : stage::failed));
        };
        check(nullptr, true);
        subject_alternative_name san;
        san.ip_addresses.push_back({std::byte{192}, std::byte{}, std::byte{2}, std::byte{1}});
        check(&san, true);
        san.dns_names.emplace_back("other.test");
        check(&san, false);
    };

    "mutual_tls_and_callback_failures_are_enforced_in_the_handshake"_test = [&] {
        auto cert = issue(ctx, role::client, nullptr, enhanced_key_usage::any);
        certificate_collection roots(ctx);
        (void)roots.add(cert).value();
        auto context = tls::certificate_context::create(cert, {}, true,
            tls::certificate_trust::create_for_x509_collection(roots)).value();
        auto client = binding::prepare(context, role::client).value();
        auto server = binding::prepare(context, role::server).value();
        ssl_client_authentication_options request{"service.test"};
        ssl_server_authentication_options options{true};
        for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            int calls = 0;
            auto run = [&](bool present, bool success) {
                auto c = client.begin_verification(request).value();
                auto s = server.begin_verification(options).value();
                auto ssl = c.native_handle();
                expect(SSL_set_min_proto_version(ssl, version) == 1 && SSL_set_max_proto_version(ssl, version) == 1) << fatal;
                if (!present) SSL_certs_clear(ssl);
                expect(connection::negotiate(ssl, s.native_handle()) == success);
                if (success) {
                    expect(!SSL_session_reused(ssl) && SSL_get_num_tickets(s.native_handle()) == 0u);
                    expect(c.verify_remote_certificate().value().accepted);
                }
                auto decision = s.verify_remote_certificate();
                auto cached = s.verify_remote_certificate();
                expect(decision.has_value() == cached.has_value());
                if (decision && cached) expect(decision->accepted == cached->accepted);
                return decision;
            };
            options.remote_certificate_validation_callback = {};
            auto missing = run(false, false);
            expect(missing && !missing->accepted && missing->errors == ssl_policy_errors::remote_certificate_not_available);
            options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) -> result<bool> {
                ++calls;
                return peer.certificate ? peer.errors == ssl_policy_errors::none :
                    !peer.chain && peer.errors == ssl_policy_errors::remote_certificate_not_available;
            };
            auto anonymous = run(false, true).value();
            expect(anonymous.accepted && !anonymous.certificate && anonymous.stages.callback == stage::passed &&
                anonymous.errors == ssl_policy_errors::remote_certificate_not_available && calls == 1);
            auto accepted = run(true, true).value();
            expect(accepted.accepted && accepted.stages.name == stage::not_requested && calls == 2);
            options.remote_certificate_validation_callback = [](const auto&) -> result<bool> { return false; };
            auto denied = run(true, false).value();
            expect(!denied.accepted && denied.errors == ssl_policy_errors::none && denied.stages.callback == stage::failed);
            expect(denied.chain && denied.chain->trusted);
            options.client_certificate_required = false;
            auto optional = run(true, true).value();
            expect(!optional.accepted && !optional.certificate && optional.stages.callback == stage::failed);
            options.client_certificate_required = true;
            options.remote_certificate_validation_callback = [](const auto&) -> result<bool> {
                return std::unexpected(error{errc::io_error, "test policy"});
            };
            auto failed = run(true, false);
            expect(!failed && failed.error().code == errc::io_error);
            options.remote_certificate_validation_callback = [](const auto&) -> result<bool> {
                throw std::runtime_error("test callback");
            };
            auto exception = run(true, false);
            expect(!exception && exception.error().code == errc::provider_failure);
        }
        expect(!server.begin_verification(request));
        expect(!client.begin_verification(ssl_server_authentication_options{}));
        for (auto name : {std::string{}, std::string("..."), std::string("bad name"), std::string("a\0b", 3)}) {
            request.target_host = name;
            auto invalid = client.begin_verification(request);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
    };

    "selection_ranks_prepared_identities_and_skips_expired_and_future_candidates"_test = [&] {
        using namespace std::chrono;
        const auto now = floor<seconds>(system_clock::now());
        auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
        auto request = certificate_request::create("CN=service.test", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
        request.add_extension(subject_alternative_name{{"service.test"}}, false).value();
        auto first = request.create_self_signed(now, now + days(2)).value();
        auto second = request.create_self_signed(now, now + days(2)).value();
        auto id = [](const certificate& cert) { return cert.fingerprint_hex(crypto::hash_algorithm::sha256).value(); };
        if (id(second) < id(first)) std::swap(first, second);
        tls::selection_policy policy;
        policy.verification_time = now;
        policy.trust = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        auto selected = [&] {
            certificate_collection matches(ctx);
            auto older = request.create_self_signed(now - days(1), now + days(1)).value();
            auto expired = request.create_self_signed(now - days(1), now).value();
            auto future = request.create_self_signed(now + seconds(1), now + days(5)).value();
            auto missing = certificate_loader::load(ctx, first.raw_data()).value();
            matches.add_range(std::array{older, future, second, missing, first, expired, first}).value();
            return tls::certificate_selector::select<binding>(matches, policy).value();
        }();
        const auto& ranked = selected.candidates;
        expect(ranked.size() == 4u && selected.errors.size() == 1u) << "eligible identities" << fatal;
        expect(ranked[0].index == 4u && ranked[1].index == 6u && ranked[2].index == 2u && ranked[3].index == 0u)
            << "expiry and fingerprint order";
        expect(id(ranked.front().identity) == id(first)) << "preferred certificate";
        expect(selected.errors.front().index == 3u && selected.errors.front().reason.code == crypto::key_errc::key_not_found)
            << "missing key diagnostic";
        certificate_collection trust(ctx);
        (void)trust.add(first).value();
        auto client = binding::prepare(tls::certificate_context::create(second, {}, true,
            tls::certificate_trust::create_for_x509_collection(trust)).value(), role::client).value();
        connection session(client, ranked.front().credentials, "service.test", false);
        const bool connected = session.handshake();
        expect(connected) << "selected credential handshake, verification code" << SSL_get_verify_result(session.client.get()) << fatal;
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(session.client.get())), first.raw_data()));
    };

    "selection_checks_usage_and_rejects_invalid_policy_before_processing_the_collection"_test = [&] {
        certificate_collection identities(ctx);
        tls::selection_policy policy;
        policy.usage = role::client;
        policy.trust = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        auto empty = tls::certificate_selector::select<binding>(identities, policy).value();
        expect(empty.candidates.empty() && empty.errors.empty());
        identities.add_range(std::array{issue(ctx, role::server),
            issue(ctx, role::client, nullptr, enhanced_key_usage::any, key_usage_flags::crl_sign),
            issue(ctx, role::client, nullptr, enhanced_key_usage::any)}).value();
        auto selected = tls::certificate_selector::select<binding>(identities, policy).value();
        expect(selected.candidates.size() == 1u && selected.candidates.front().index == 2u);
        expect(selected.errors.size() == 2u && std::ranges::all_of(selected.errors, [](const auto& e) {
            return e.reason.code == crypto::key_errc::incompatible_key;
        }));
        policy.usage = static_cast<role>(42);
        auto invalid = tls::certificate_selector::select<binding>(identities, policy);
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        policy.usage = role::server;
        policy.verification_time = (std::chrono::sys_seconds::max)();
        auto invalid_time = tls::certificate_selector::select<binding>(identities, policy);
        expect(!invalid_time && invalid_time.error().code == errc::invalid_argument);
        policy.verification_time.reset();
        identities.add_range(std::vector<certificate>(certificate_collection_limits{}.max_certificates, identities.at(0))).value();
        auto oversized = tls::certificate_selector::select<binding>(identities, policy);
        expect(!oversized && oversized.error().code == errc::limit_exceeded);
    };

    "provider_stops_at_the_first_usable_identity_while_selection_is_exhaustive"_test = [&] {
        using namespace std::chrono;
        auto preferred = issue(ctx, role::client, nullptr, nullptr, key_usage_flags::digital_signature, hours(2));
        auto newer = issue(ctx, role::server, nullptr, nullptr, key_usage_flags::digital_signature, hours(3));
        auto older = issue(ctx, role::client);
        auto missing = certificate_loader::load(ctx, older.raw_data()).value();
        tls::certificate_inputs inputs{certificate_collection(ctx), {},
            tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
        inputs.identities.add_range(std::array{missing, preferred, newer, older}).value();
        tls::selection_policy policy{role::client, {}, {}, inputs.trust};
        auto all = tls::certificate_selector::select<binding>(inputs.identities, policy).value();
        expect(all.candidates.size() == 2u && all.candidates[0].index == 1u && all.candidates[1].index == 3u);
        expect(all.errors.size() == 2u && all.errors[0].index == 2u && all.errors[1].index == 0u);

        auto provider = credentials::create([&] { return inputs; }, role::client).value();
        auto active = provider.current().value();
        expect(std::ranges::equal(active->identity.raw_data(), preferred.raw_data()));
        auto errors = provider.selection_errors().value();
        expect(errors.size() == 1u && errors.front().index == 2u && errors.front().reason.code == crypto::key_errc::incompatible_key);

        inputs.identities.clear();
        inputs.identities.add_range(std::array{missing, newer}).value();
        auto failed = provider.refresh();
        expect(!failed && failed.error().code == crypto::key_errc::incompatible_key);
        errors = provider.selection_errors().value();
        expect(errors.size() == 2u && errors[0].index == 1u && errors[1].index == 0u);
        expect(provider.current().value() == active);
    };

    "verification_servers_require_fresh_authentication_when_offered_a_resumable_session"_test = [&] {
        auto cert = issue(ctx, role::client, nullptr, enhanced_key_usage::any);
        certificate_collection roots(ctx);
        (void)roots.add(cert).value();
        auto context = tls::certificate_context::create(cert, {}, true,
            tls::certificate_trust::create_for_x509_collection(roots)).value();
        auto client = binding::prepare(context, role::client).value();
        auto server = binding::prepare(context, role::server).value();
        auto receive_tickets = [](SSL* c, SSL* s) {
            // Reading application data also consumes TLS 1.3 NewSessionTicket records.
            char byte = 0;
            expect(SSL_write(s, "x", 1) == 1 && SSL_read(c, &byte, 1) == 1 && byte == 'x') << fatal;
        };
        for (auto [version, ticket] : {std::pair{TLS1_2_VERSION, false}, std::pair{TLS1_2_VERSION, true},
                 std::pair{TLS1_3_VERSION, true}}) {
            auto configure = [&](SSL* c, SSL* s) {
                expect(SSL_set_min_proto_version(c, version) == 1 && SSL_set_max_proto_version(c, version) == 1) << fatal;
                if (!ticket) SSL_set_options(c, SSL_OP_NO_TICKET);
                // Match the mTLS session ID context so a mismatch cannot explain a full handshake.
                constexpr unsigned char id[] = "ssc-test";
                expect(SSL_set_session_id_context(s, id, sizeof(id)) == 1) << fatal;
            };
            for (bool isolated : {false, true}) {
                connection warm(client, server, "service.test", true);
                configure(warm.client.get(), warm.server.get());
                expect(warm.handshake() && !SSL_session_reused(warm.client.get())) << fatal;
                receive_tickets(warm.client.get(), warm.server.get());
                auto session = SSL_get_session(warm.client.get());
                expect(session && SSL_SESSION_is_resumable(session) && bool(SSL_SESSION_has_ticket(session)) == ticket)
                    << "usable raw session" << version << ticket << fatal;

                connection next(client, server, "service.test", true);
                auto c = next.client.get();
                auto offer = [&](SSL* s) {
                    configure(c, s);
                    expect(SSL_set_session(c, session) == 1) << fatal;
                    expect(connection::negotiate(c, s)) << "reconnect" << version << ticket << fatal;
                };
                if (!isolated) {
                    offer(next.server.get());
                    expect(SSL_session_reused(c) && SSL_session_reused(next.server.get()))
                        << "raw resumption control" << version << ticket << fatal;
                    continue;
                }

                int calls = 0;
                ssl_server_authentication_options options{true};
                options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
                    ++calls;
                    return peer.errors == ssl_policy_errors::none && peer.certificate &&
                        std::ranges::equal(peer.certificate->raw_data(), cert.raw_data());
                };
                auto verifier = server.begin_verification(options).value();
                auto s = verifier.native_handle();
                offer(s);
                expect(!SSL_session_reused(c) && !SSL_session_reused(s));
                expect(verifier.verify_remote_certificate().value().accepted && calls == 1);
                receive_tickets(c, s);
                auto fresh = SSL_get_session(c);
                expect(!fresh || !SSL_SESSION_is_resumable(fresh)) << "no reusable session issued";
            }
        }
    };

    "reconnects_reauthenticate_after_renewal_and_policy_changes"_test = [&] {
        authority root("SSC Reconnect Root");
        auto anchor = certificate_loader::load(ctx, encode(root.cert.get())).value();
        auto first = issue(ctx, role::server, &root);
        auto renewal = issue(ctx, role::server, &root, nullptr, key_usage_flags::digital_signature, std::chrono::hours(2));
        auto client = issue(ctx, role::client);
        for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            for (bool mutual : {false, true}) {
                tests::check_reconnects<binding>(first, renewal, anchor, client, mutual,
                    [version](const auto& outbound, const auto& inbound, bool accepted) {
                        auto c = outbound.native_handle();
                        auto s = inbound.native_handle();
                        expect(SSL_set_min_proto_version(c, version) == 1 && SSL_set_max_proto_version(c, version) == 1) << fatal;
                        expect(connection::negotiate(c, s) == accepted) << "OpenSSL handshake" << fatal;
                        expect(!SSL_session_reused(c) && !SSL_session_reused(s));
                        if (accepted) expect(SSL_version(c) == version && SSL_version(s) == version);
                        return [c, s] {
                            char byte = 0;
                            return SSL_write(c, "a", 1) == 1 && SSL_read(s, &byte, 1) == 1 && byte == 'a';
                        };
                    });
            }
        }
    };

    "refresh_keeps_live_connections_and_publishes_a_usable_renewal"_test = [&] {
        using namespace std::chrono;
        auto now = floor<seconds>(system_clock::now());
        authority root("SSC Renewal Root");
        auto first = issue(ctx, role::server, &root);
        auto renewal = issue(ctx, role::server, &root, nullptr, key_usage_flags::digital_signature, hours(2));
        auto pending = certificate_loader::load(ctx, renewal.raw_data()).value();
        auto store = certificate_store::open_memory(ctx).value();
        bool unavailable = false;
        auto load = [&]() -> result<tls::certificate_inputs> {
            if (unavailable) return std::unexpected(error{errc::io_error, "test source"});
            return tls::certificate_inputs{store.certificates().value(), {},
                tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
        };
        auto clock = [&] { return now; };
        auto empty = credentials::create(load, role::server, clock);
        expect(!empty && empty.error().code == store_errc::not_found);
        store.add(first).value();
        auto provider = credentials::create(load, role::server, clock).value();
        auto original = provider.current().value();
        certificate_collection roots(ctx);
        (void)roots.add(certificate_loader::load(ctx, encode(root.cert.get())).value()).value();
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client), {}, true,
            tls::certificate_trust::create_for_x509_collection(roots)).value(), role::client).value();
        connection live(client, original->credentials, "service.test", false);
        const bool connected = live.handshake();
        expect(connected) << "initial handshake" << SSL_get_verify_result(live.client.get()) << fatal;
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(live.client.get())), first.raw_data()));

        store.add(pending).value();
        auto unchanged = provider.refresh_with_snapshot().value();
        expect(unchanged.status == tls::refresh_status::unchanged && unchanged.active == original);
        auto errors = provider.selection_errors().value();
        expect(errors.size() == 1u && errors.front().index == 1u && errors.front().reason.code == crypto::key_errc::key_not_found);
        store.remove(first).value();
        auto missing_key = provider.refresh();
        expect(!missing_key && missing_key.error().code == crypto::key_errc::key_not_found);
        store.remove(pending).value();
        auto missing = provider.refresh();
        expect(!missing && missing.error().code == store_errc::not_found);
        unavailable = true;
        auto io = provider.refresh_with_snapshot();
        expect(!io && io.error().code == errc::io_error);
        expect(provider.current().value() == original);
        now = first.not_after().value();
        expect(!provider.current());

        unavailable = false;
        now -= minutes(1);
        store.add(first).value();
        store.add(renewal).value();
        auto update = provider.refresh_with_snapshot().value();
        expect(update.status == tls::refresh_status::replaced && update.active == provider.current().value());
        auto fresh = update.active;
        expect(fresh != original && provider.selection_errors().value().empty());
        connection next(client, fresh->credentials, "service.test", false);
        const bool renewed = next.handshake();
        expect(renewed) << "renewed handshake" << SSL_get_verify_result(next.client.get()) << fatal;
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(next.client.get())), renewal.raw_data()));
        provider.withdraw().value();
        expect(!provider.current());
        char byte = 0;
        expect(SSL_write(live.client.get(), "a", 1) == 1 && SSL_read(live.server.get(), &byte, 1) == 1 && byte == 'a');
        expect(SSL_write(next.client.get(), "b", 1) == 1 && SSL_read(next.server.get(), &byte, 1) == 1 && byte == 'b');
        expect(provider.refresh().value() == tls::refresh_status::replaced);
    };

    "refresh_detects_selected_chain_and_peer_trust_changes_without_a_new_leaf"_test = [&] {
        authority root("SSC Refresh Root");
        authority issuer("SSC Refresh Issuer", &root);
        auto anchor = certificate_loader::load(ctx, encode(root.cert.get())).value();
        auto intermediate = certificate_loader::load(ctx, encode(issuer.cert.get())).value();
        certificate_collection roots(ctx);
        (void)roots.add(anchor).value();
        tls::certificate_inputs inputs{certificate_collection(ctx), certificate_collection(ctx),
            tls::certificate_trust::create_for_x509_collection(roots)};
        (void)inputs.identities.add(issue(ctx, role::server, &issuer)).value();
        auto provider = credentials::create([&] { return inputs; }, role::server).value();
        auto first = provider.current().value();
        auto client = binding::prepare(tls::certificate_context::create(issue(ctx, role::client, &root), {}, true,
            inputs.trust).value(), role::client).value();
        connection partial(client, first->credentials, "service.test", false);
        expect(!partial.handshake());
        (void)inputs.additional_certificates.add(intermediate).value();
        expect(provider.refresh().value() == tls::refresh_status::replaced);
        auto complete = provider.current().value();
        connection trusted(client, complete->credentials, "service.test", true);
        expect(trusted.handshake());
        expect(provider.refresh().value() == tls::refresh_status::unchanged);
        expect(complete == provider.current().value());
        inputs.trust = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        (void)inputs.additional_certificates.add(anchor).value();
        expect(provider.refresh().value() == tls::refresh_status::replaced);
        auto changed = provider.current().value();
        connection rejected(client, changed->credentials, "service.test", true);
        expect(!rejected.handshake() && SSL_get_verify_result(rejected.server.get()) != X509_V_OK);
    };

    "expiry_during_preparation_preserves_the_snapshot_but_updates_selection_errors"_test = [&] {
        auto old = issue(ctx, role::client, nullptr, nullptr, key_usage_flags::digital_signature, std::chrono::hours(2));
        auto short_lived = issue(ctx, role::client);
        auto pending = certificate_loader::load(ctx, old.raw_data()).value();
        auto now = short_lived.not_before().value() + std::chrono::minutes(30);
        tls::certificate_inputs inputs{certificate_collection(ctx), {},
            tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
        inputs.identities.add_range(std::array{pending, old}).value();
        bool advance = false;
        auto provider = credentials::create([&] { return inputs; }, role::client, [&] {
            auto at = now;
            if (advance) now = short_lived.not_after().value();
            return at;
        }).value();
        auto previous = provider.current().value();
        auto errors = provider.selection_errors().value();
        expect(errors.size() == 1u && errors.front().index == 0u);
        inputs.identities.clear();
        inputs.identities.add_range(std::array{short_lived, pending}).value();
        advance = true;
        auto refresh = provider.refresh();
        expect(!refresh && refresh.error().code == store_errc::not_found);
        expect(provider.current().value() == previous);
        errors = provider.selection_errors().value();
        expect(errors.size() == 1u && errors.front().index == 1u && errors.front().reason.code == crypto::key_errc::key_not_found);
    };

    "refresh_reports_the_published_generation_even_when_it_expires_before_delivery"_test = [&] {
        using namespace std::chrono;
        auto initial = issue(ctx, role::client);
        auto renewal = issue(ctx, role::client, nullptr, nullptr, key_usage_flags::digital_signature, hours(2));
        tls::certificate_inputs inputs{certificate_collection(ctx), {},
            tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
        (void)inputs.identities.add(initial).value();
        auto now = initial.not_before().value();
        auto provider = credentials::create([&] { return inputs; }, role::client, [&] {
            return std::exchange(now, now + seconds(1));
        }).value();
        (void)inputs.identities.add(renewal).value();
        // Ranking and publication see a valid renewal; the next clock read reaches NotAfter.
        now = renewal.not_after().value() - seconds(2);
        auto update = provider.refresh_with_snapshot().value();
        auto current = provider.current();
        expect(!current && current.error().code == store_errc::not_found);
        expect(update.status == tls::refresh_status::replaced && update.active &&
            std::ranges::equal(update.active->identity.raw_data(), renewal.raw_data()));
    };

    "reimporting_the_same_key_is_unchanged_unless_its_export_policy_changes"_test = [&] {
        using namespace std::chrono;
        using namespace ssc::crypto;
        auto key = private_key::generate_ec(ctx, ec_curve::nist_p256, key_export_policy::exportable).value();
        auto encoded = key.export_unencrypted_pkcs8().value();
        auto request = certificate_request::create("CN=service.test", key, signature_scheme::ecdsa_p256_sha256).value();
        auto now = floor<seconds>(system_clock::now());
        auto cert = request.create_self_signed(now - hours(1), now + hours(1)).value();
        auto policy = key_export_policy::exportable;
        auto provider = credentials::create([&] {
            auto reloaded = private_key::import_unencrypted_der(ctx, private_key_format::pkcs8, encoded.bytes(), policy).value();
            auto leaf = certificate_loader::load(ctx, cert.raw_data()).value();
            tls::certificate_inputs inputs{certificate_collection(ctx), {},
                tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
            (void)inputs.identities.add(leaf.copy_with_private_key(reloaded).value()).value();
            return inputs;
        }, role::server).value();
        auto first = provider.current().value();
        expect(provider.refresh().value() == tls::refresh_status::unchanged);
        expect(provider.current().value() == first);
        policy = key_export_policy::non_exportable;
        expect(provider.refresh().value() == tls::refresh_status::replaced);
        auto current = provider.current().value();
        auto denied = current->identity.get_private_key().value().export_unencrypted_pkcs8();
        expect(!denied && denied.error().code == key_errc::key_not_exportable);
    };

    "readers_can_use_the_previous_generation_during_a_blocked_refresh"_test = [&] {
        using namespace std::chrono;
        auto initial = issue(ctx, role::client);
        auto renewal = issue(ctx, role::client);
        std::promise<void> entered, resume;
        bool pause = false;
        auto provider = credentials::create([&] {
            tls::certificate_inputs inputs{certificate_collection(ctx), {},
                tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx))};
            if (pause) {
                entered.set_value();
                resume.get_future().wait();
            }
            (void)inputs.identities.add(pause ? renewal : initial).value();
            return inputs;
        }, role::client).value();
        auto before = provider.current().value();
        pause = true;
        auto writer = std::async(std::launch::async, [&] { return provider.refresh_with_snapshot(); });
        entered.get_future().wait();
        auto reader = std::async(std::launch::async, [&] { return provider.current(); });
        auto status = reader.wait_for(seconds(5));
        resume.set_value();
        expect(status == std::future_status::ready && reader.get().value() == before);
        writer.wait();
        provider.withdraw().value();
        auto notification = writer.get().value();
        expect(!provider.current() && notification.status == tls::refresh_status::replaced);
        expect(std::ranges::equal(notification.active->identity.raw_data(), renewal.raw_data()));
    };

    "bindings_present_the_selected_chain_and_verify_peers_over_memory_bios"_test = [&] {
        authority root("SSC Root");
        authority issuer("SSC Issuer", &root);
        auto intermediate = encode(issuer.cert.get());
        auto prepare = [&](role usage, bool trusted) {
            auto identity = issue(ctx, usage, &issuer);
            auto roots = certificate_store::open_memory(ctx).value();
            if (trusted) roots.add(certificate_loader::load(ctx, encode(root.cert.get())).value()).value();
            auto trust = tls::certificate_trust::create_for_x509_store(roots).value();
            certificate_collection candidates(ctx);
            (void)candidates.add(certificate_loader::load(ctx, intermediate).value()).value();
            auto snapshot = tls::certificate_context::create(identity, candidates, true, trust).value();
            auto key = identity.get_private_key().value();
            expect(!key.export_unencrypted_pkcs8());
            return std::pair{binding::prepare(snapshot, usage).value(), identity.export_der()};
        };
        auto [inbound, server_der] = prepare(role::server, true);
        auto [outbound, client_der] = prepare(role::client, true);
        connection ordinary(outbound, inbound, "service.test", false);
        expect(ordinary.handshake()) << fatal;
        expect(!SSL_get0_peer_certificate(ordinary.server.get()));

        connection live(outbound, inbound, "service.test", true);
        expect(live.handshake()) << fatal;
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(live.client.get())), server_der));
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(live.server.get())), client_der));
        auto chain = SSL_get_peer_cert_chain(live.client.get());
        expect(sk_X509_num(chain) == 2) << fatal;
        expect(std::ranges::equal(encode(sk_X509_value(chain, 1)), intermediate));
        auto client_chain = SSL_get_peer_cert_chain(live.server.get());
        expect(sk_X509_num(client_chain) == 1) << fatal;
        expect(std::ranges::equal(encode(sk_X509_value(client_chain, 0)), intermediate));

        connection wrong(outbound, inbound, "wrong.test", false);
        expect(!wrong.handshake() && SSL_get_verify_result(wrong.client.get()) == X509_V_ERR_HOSTNAME_MISMATCH);
        auto untrusted = prepare(role::client, false).first;
        connection unknown(untrusted, inbound, "service.test", false);
        expect(!unknown.handshake() && SSL_get_verify_result(unknown.client.get()) != X509_V_OK);
        auto candidate = tls::certificate_context::create(issue(ctx, role::client)).value();
        auto rejected = binding::prepare(candidate, role::server);
        expect(!rejected && rejected.error().code == crypto::key_errc::incompatible_key);
        char value = 0;
        expect(SSL_write(live.client.get(), "x", 1) == 1 && SSL_read(live.server.get(), &value, 1) == 1 && value == 'x');
    };

    "peer_issuer_candidates_complete_a_missing_chain_but_are_never_roots"_test = [&] {
        authority root("SSC Local Root");
        authority issuer("SSC Missing Issuer", &root);
        auto leaf = issue(ctx, role::server, &issuer);
        auto inbound = binding::prepare(tls::certificate_context::create(leaf).value(), role::server).value();
        auto client = [&](bool include_root) {
            certificate_collection trust(ctx);
            (void)trust.add(certificate_loader::load(ctx, encode(issuer.cert.get())).value()).value();
            if (include_root) (void)trust.add(certificate_loader::load(ctx, encode(root.cert.get())).value()).value();
            auto snapshot = tls::certificate_context::create(issue(ctx, role::client), {}, true,
                tls::certificate_trust::create_for_x509_collection(std::move(trust))).value();
            return binding::prepare(snapshot, role::client).value();
        };
        auto trusted = client(true);
        auto incomplete = client(false);
        for (int version : {TLS1_2_VERSION, TLS1_3_VERSION}) {
            connection accepted(trusted, inbound, "service.test", false);
            expect(SSL_set_min_proto_version(accepted.client.get(), version) == 1 &&
                SSL_set_max_proto_version(accepted.client.get(), version) == 1) << fatal;
            expect(accepted.handshake()) << fatal;
            expect(sk_X509_num(SSL_get_peer_cert_chain(accepted.client.get())) == 1);
            expect(sk_X509_num(SSL_get0_verified_chain(accepted.client.get())) == 3);
            connection denied(incomplete, inbound, "service.test", false);
            expect(X509_VERIFY_PARAM_set_flags(SSL_get0_param(denied.client.get()), X509_V_FLAG_PARTIAL_CHAIN) == 1);
            expect(!denied.handshake() && SSL_get_verify_result(denied.client.get()) != X509_V_OK);
        }
    };

    "any_eku_allows_both_tls_roles_but_does_not_override_other_checks"_test = [&] {
        authority root("SSC EKU Root");
        authority issuer("SSC EKU Issuer", &root, enhanced_key_usage::any);
        certificate_collection roots(ctx), extra(ctx);
        (void)roots.add(certificate_loader::load(ctx, encode(root.cert.get())).value()).value();
        (void)extra.add(certificate_loader::load(ctx, encode(issuer.cert.get())).value()).value();
        auto trust = tls::certificate_trust::create_for_x509_collection(roots);
        auto target = issue(ctx, role::client, &issuer, enhanced_key_usage::any);
        auto snapshot = tls::certificate_context::create(target, extra, true, trust).value();
        auto server = binding::prepare(snapshot, role::server);
        auto client = binding::prepare(snapshot, role::client);
        expect(server && client) << fatal;
        connection both(*client, *server, "service.test", true);
        expect(both.handshake()) << fatal;
        expect(SSL_get_verify_result(both.client.get()) == X509_V_OK &&
            SSL_get_verify_result(both.server.get()) == X509_V_OK);
        expect(std::ranges::equal(encode(SSL_get0_peer_certificate(both.client.get())), target.raw_data()));
        connection wrong(*client, *server, "wrong.test", false);
        expect(!wrong.handshake() && SSL_get_verify_result(wrong.client.get()) == X509_V_ERR_HOSTNAME_MISMATCH);

        auto bad_key = issue(ctx, role::client, &issuer, enhanced_key_usage::any, key_usage_flags::crl_sign);
        auto bad_context = tls::certificate_context::create(bad_key, extra, true, trust).value();
        auto denied = binding::prepare(bad_context, role::client);
        expect(!denied && denied.error().code == crypto::key_errc::incompatible_key);

        authority restricted("SSC Client CA", &root, enhanced_key_usage::client_auth);
        extra.clear();
        (void)extra.add(certificate_loader::load(ctx, encode(restricted.cert.get())).value()).value();
        auto restricted_leaf = issue(ctx, role::server, &restricted, enhanced_key_usage::any);
        auto restricted_context = tls::certificate_context::create(restricted_leaf, extra, true, trust).value();
        auto restricted_server = binding::prepare(restricted_context, role::server).value();
        connection rejected(*client, restricted_server, "service.test", false);
        expect(!rejected.handshake() && SSL_get_verify_result(rejected.client.get()) == X509_V_ERR_INVALID_PURPOSE);
        auto outbound = client->begin_verification(ssl_client_authentication_options{"service.test"}).value();
        auto inbound = restricted_server.begin_verification(ssl_server_authentication_options{}).value();
        expect(!connection::negotiate(outbound.native_handle(), inbound.native_handle()));
        auto decision = outbound.verify_remote_certificate().value();
        expect(!decision.accepted && decision.errors == ssl_policy_errors::remote_certificate_chain_errors);
        expect(decision.stages.path == stage::passed && decision.stages.name == stage::passed &&
            decision.stages.purpose == stage::failed);
        expect(decision.chain && !decision.chain->trusted && decision.chain->elements.size() == 3u &&
            decision.chain->elements[1].status == chain_status_flags::not_valid_for_usage);
    };

    "bindings_reject_other_backends_and_preserve_native_errors"_test = [&] {
        auto snapshot = tls::certificate_context::create(issue(ctx, role::client)).value();
        auto invalid = binding::prepare(snapshot, static_cast<role>(42));
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        if (provider_context::available(provider::cng)) {
            auto cng = provider_context::create(provider::cng).value();
            auto mismatch = binding::prepare(tls::certificate_context::create(issue(cng, role::client)).value(), role::client);
            expect(!mismatch && mismatch.error().code == errc::provider_mismatch);
            certificate_collection identities(cng);
            (void)identities.add(issue(cng, role::client)).value();
            auto selection = tls::certificate_selector::select<binding>(identities, {role::client});
            expect(!selection && selection.error().code == errc::provider_mismatch);
        }
        ERR_clear_error();
        ERR_raise(ERR_LIB_USER, 42);
        auto previous = ERR_peek_last_error();
        auto result = binding::prepare(snapshot, role::client);
        expect(result.has_value()) << fatal;
        auto moved = std::move(*result);
        expect(!result->native_handle() && moved.native_handle() != nullptr);
        expect(!binding::prepare(snapshot, role::server));
        expect(previous && ERR_get_error() == previous && !ERR_peek_error());
    };
}
