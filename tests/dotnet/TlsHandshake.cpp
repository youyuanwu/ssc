module;
#include <openssl/ssl.h>
#include <openssl/err.h>

module ssc.tests.dotnet;
import std;
import ssc.tls.openssl;
#ifdef TEST_WINDOWS_TLS
import ssc.tests.schannel;
import ssc.tls.schannel;
#endif

using namespace ssc;
using namespace ssc::x509;

namespace {

struct openssl_endpoint {
    tls::openssl::verification_context session;
    std::string_view status = "pending";
    int version;
    byte_view expected;

    openssl_endpoint(const tls::openssl::binding& binding, bool client, bool mutual, int protocol,
        const char* host, byte_view peer, bool request_optional_client = false)
        : openssl_endpoint(client ? binding.begin_verification(tls::ssl_client_authentication_options{host}).value()
                                  : binding.begin_verification(tls::ssl_server_authentication_options{mutual}).value(),
            protocol, client || mutual ? peer : byte_view{})
    {
        // Fixture: send CertificateRequest without requiring a certificate in the reply.
        if (request_optional_client) SSL_set_verify(session.native_handle(), SSL_VERIFY_PEER, nullptr);
    }

    openssl_endpoint(tls::openssl::verification_context connection, int protocol, byte_view peer)
        : session(std::move(connection)), version(protocol), expected(peer)
    {
        auto ssl = session.native_handle();
        if (!ssl || SSL_set_min_proto_version(ssl, version) != 1 || SSL_set_max_proto_version(ssl, version) != 1) {
            throw std::runtime_error("OpenSSL protocol setup");
        }
        SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        if (!SSL_get_rbio(ssl) || !SSL_get_wbio(ssl)) throw std::runtime_error("OpenSSL memory BIO");
    }

    void feed(byte_view input)
    {
        if (input.empty()) return;
        std::size_t written = 0;
        if (BIO_write_ex(SSL_get_rbio(session.native_handle()), input.data(), input.size(), &written) != 1 ||
            written != input.size()) throw std::runtime_error("TLS input");
    }

    bytes step(byte_view input)
    {
        feed(input);
        auto ssl = session.native_handle();
        ERR_clear_error();
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) {
            auto decision = session.verify_remote_certificate().value();
            if (!decision.accepted || SSL_version(ssl) != version || SSL_session_reused(ssl)) {
                throw std::runtime_error("Unexpected negotiated TLS version or peer status");
            }
            if (decision.certificate) {
                if (!decision.chain || (!decision.chain->trusted && decision.stages.callback != tls::validation_stage_status::passed) ||
                    !std::ranges::equal(decision.certificate->raw_data(), expected))
                    throw std::runtime_error("Unexpected TLS peer certificate");
            } else if (!expected.empty() || decision.errors != tls::ssl_policy_errors::remote_certificate_not_available) {
                throw std::runtime_error("Missing TLS peer certificate");
            }
            status = "accepted";
        } else if (SSL_get_error(ssl, rc) != SSL_ERROR_WANT_READ) {
            auto error = SSL_get_verify_result(ssl);
            auto decision = session.verify_remote_certificate();
            if (!decision || decision->accepted) throw std::runtime_error("Missing TLS rejection diagnostics");
            if ((error == X509_V_ERR_HOSTNAME_MISMATCH || error == X509_V_ERR_IP_ADDRESS_MISMATCH) &&
                decision->errors == tls::ssl_policy_errors::remote_certificate_name_mismatch) status = "openssl-name";
            else if ((decision->errors & tls::ssl_policy_errors::remote_certificate_chain_errors) != tls::ssl_policy_errors::none &&
                decision->chain && !decision->chain->trusted) {
                status = error == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ? "openssl-trust" : "openssl-chain";
            }
            else throw std::runtime_error(std::format("Unexpected OpenSSL handshake error: {} ({})", ERR_peek_last_error(), error));
            ERR_clear_error();
        }
        return drain();
    }

    bytes drain()
    {
        auto bio = SSL_get_wbio(session.native_handle());
        bytes token(BIO_ctrl_pending(bio));
        std::size_t read = 0;
        if (!token.empty() && (BIO_read_ex(bio, token.data(), token.size(), &read) != 1 || read != token.size())) {
            throw std::runtime_error("TLS output");
        }
        return token;
    }

    void check_record(byte_view input)
    {
        feed(input);
        unsigned char value = 0;
        if (status != "accepted" || SSL_read(session.native_handle(), &value, 1) != 1 || value != 42) {
            throw std::runtime_error("TLS application record mismatch");
        }
    }
};

bool accept_combined_errors(const tls::peer_validation_context& peer)
{
    using enum tls::ssl_policy_errors;
    return peer.errors == (remote_certificate_name_mismatch | remote_certificate_chain_errors) &&
        peer.certificate && peer.chain && !peer.chain->trusted &&
        peer.chain->status == chain_status_flags::partial_chain &&
        peer.stages.name == tls::validation_stage_status::failed;
}

tls::remote_certificate_validation_callback read_policy()
{
    auto mode = read_text("policy");
    if (mode == "default") return {};
    if (mode == "custom") return accept_combined_errors;
    if (mode == "critical") return [](const tls::peer_validation_context& peer) {
        using enum chain_status_flags;
        if (!peer.certificate || !peer.chain || peer.chain->trusted || peer.stages.name != tls::validation_stage_status::passed ||
            peer.errors != tls::ssl_policy_errors::remote_certificate_chain_errors) return false;
        auto expected = has_not_supported_critical_extension;
        if (peer.certificate->selected_provider() == provider::cng) expected = expected | invalid_extension;
        return peer.chain->status == expected && peer.chain->elements.front().status == expected;
    };
    throw std::runtime_error("Unknown TLS validation policy");
}

void send_validation(const tls::peer_validation_result& peer)
{
    std::cout << "accepted=" << peer.accepted << '\n'
              << "errors=" << std::to_underlying(peer.errors) << '\n'
              << "name-incomplete=" << (peer.stages.name == tls::validation_stage_status::incomplete) << '\n'
              << "chain=" << (peer.chain ? std::to_underlying(peer.chain->status) : 0) << std::endl;
}

#ifdef TEST_WINDOWS_TLS
std::string_view negotiate(openssl_endpoint& ssl, const tls::schannel::binding& binding,
    bool windows_client, bool mutual, const char* host, tls::peer_validation_result* evidence = nullptr,
    tls::remote_certificate_validation_callback callback = {})
{
    tls::ssl_client_authentication_options options{host};
    options.remote_certificate_validation_callback = std::move(callback);
    auto session = windows_client ? binding.begin_verification(std::move(options)).value()
                                  : binding.begin_verification(tls::ssl_server_authentication_options{mutual}).value();
    tests::schannel_endpoint windows(session);
    bytes token;
    for (int round = 0; round < 32; ++round) {
        if (round && token.empty()) break;
        const bool from_windows = (round % 2 == 0) == windows_client;
        if (from_windows) {
            token = windows.step(std::move(token));
        } else {
            token = ssl.step(token);
            if (ssl.status.starts_with("openssl-")) return ssl.status;
        }
        if (windows.complete && ssl.status == "accepted") {
            if (windows.resumed()) throw std::runtime_error("Unexpected Schannel session reuse");
            auto peer = session.verify_remote_certificate().value();
            if (evidence) *evidence = peer;
            if (!peer.accepted) return "windows-rejected";
            // A TLS 1.3 server can emit a session ticket with its final SSPI token.
            if (from_windows) ssl.feed(token);
            ssl.check_record(windows.encrypt_byte());
            return "accepted";
        }
    }
    throw std::runtime_error("Schannel/OpenSSL handshake stalled");
}
#endif

void exchange(openssl_endpoint& ssl)
{
    for (int round = 0; round < 32; ++round) {
        auto action = read_text("action");
        if (action == "end") return;
        if (action == "record") {
            ssl.check_record(read_bytes("input"));
            return;
        }
        if (action != "step" || ssl.status != "pending") throw std::runtime_error("Unexpected TLS exchange");
        auto output = ssl.step(read_bytes("input"));
        std::cout << "status=" << ssl.status << std::endl;
        send("output", output);
    }
    throw std::runtime_error("SslStream/OpenSSL handshake stalled");
}

void compare_managed(const tls::openssl::binding& binding, bool client, bool mutual,
    int version, const char* host, byte_view peer, bool omit_client_certificate = false, bool request_optional_client = false)
{
    for (auto mode : {"default", "diagnostic"}) {
        std::cout << "mode=" << mode << std::endl;
        openssl_endpoint endpoint(binding, client, mutual, version, host, peer, request_optional_client);
        if (omit_client_certificate) SSL_certs_clear(endpoint.session.native_handle());
        exchange(endpoint);
    }
}

int tls_version(std::string_view protocol)
{
    if (protocol == "12") return TLS1_2_VERSION;
    if (protocol == "13") return TLS1_3_VERSION;
    throw std::runtime_error("Expected TLS 1.2 or 1.3");
}

tls::certificate_trust peer_trust(const provider_context& ctx, const certificate& root, bool trusted)
{
    certificate_collection roots(ctx);
    if (trusted) (void)roots.add(root).value();
    return tls::certificate_trust::create_for_x509_collection(std::move(roots));
}

certificate client_identity(const crypto::private_key& key)
{
    using namespace std::chrono;
    auto request = certificate_request::create("CN=SSC Client", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
    auto now = floor<seconds>(system_clock::now());
    return request.create_self_signed(now - hours(1), now + hours(1)).value();
}

void check_server_peer(const provider_context& ctx, const tls::openssl::binding& client,
    const tls::openssl::binding& server, int version, byte_view leaf)
{
    tls::ssl_client_authentication_options options{read_text("target")};
    auto& policy = options.certificate_chain_policy.emplace(ctx);
    policy.trust_mode = chain_trust_mode::custom_root_trust;
    read_store(ctx, "anchor", policy.custom_trust_store);
    auto purpose = read_text("purpose");
    if (!purpose.empty()) policy.application_policy.push_back(std::move(purpose));
    options.remote_certificate_validation_callback = read_policy();

    openssl_endpoint outbound(client.begin_verification(std::move(options)).value(), version, leaf);
    openssl_endpoint inbound(server.begin_verification(tls::ssl_server_authentication_options{}).value(), version, {});
    bytes token;
    for (int round = 0; round < 32; ++round) {
        auto& side = round % 2 == 0 ? outbound : inbound;
        token = side.step(token);
        if (outbound.status.starts_with("openssl-") ||
            (outbound.status == "accepted" && inbound.status == "accepted")) {
            auto peer = outbound.session.verify_remote_certificate().value();
            if (!peer.certificate || !std::ranges::equal(peer.certificate->raw_data(), leaf)) {
                throw std::runtime_error("SSC verified a different server certificate");
            }
            if (peer.accepted) {
                auto ssl = outbound.session.native_handle();
                if (SSL_write(ssl, "*", 1) != 1) throw std::runtime_error("SSC TLS write");
                inbound.check_record(outbound.drain());
            }
            send_validation(peer);
            return;
        }
        if (token.empty()) break;
    }
    throw std::runtime_error("SSC client/server handshake stalled");
}

#ifdef TEST_WINDOWS_TLS
void check_system_refresh(const provider_context& ctx, const crypto::private_key& key,
    const tls::schannel::binding& server, byte_view server_der)
{
    tls::certificate_inputs inputs{certificate_collection(ctx)};
    (void)inputs.identities.add(client_identity(key)).value();
    auto provider = tls::certificate_provider<tls::openssl::binding>::create([&] { return inputs; }, tls::role::client).value();
    auto connect = [&](const auto& snapshot) {
        openssl_endpoint client(snapshot->credentials, true, false, TLS1_2_VERSION, "service.test", server_der);
        return negotiate(client, server, false, false, "service.test");
    };
    auto previous = provider.current().value();
    if (connect(previous) != "openssl-trust") throw std::runtime_error("Expected empty system bundle");
    std::cout << "system-trust=untrusted" << std::endl;
    if (read_text("refresh") != "ready" || provider.refresh().value() != tls::refresh_status::replaced ||
        connect(provider.current().value()) != "accepted" || connect(previous) != "openssl-trust" ||
        provider.refresh().value() != tls::refresh_status::unchanged) {
        throw std::runtime_error("OpenSSL system trust rotation");
    }
    std::cout << "system-trust=trusted" << std::endl;
}
#endif

}

void check_tls_handshakes(const provider_context& ctx)
{
    auto client_key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
    auto outbound = tls::openssl::binding::prepare(
        tls::certificate_context::create(client_identity(client_key)).value(), tls::role::client).value();
    auto key = crypto::private_key::generate_rsa(ctx, 2048).value();
    send("spki", key.public_key().value().export_subject_public_key_info());
    for (;;) {
        auto protocol = read_text("protocol");
        if (protocol.empty()) return;
        auto version = tls_version(protocol);
        auto mode = read_text("endpoint");
        if (mode != "server" && mode != "client" && mode != "anonymous-client") {
            throw std::runtime_error("Unknown OpenSSL test endpoint");
        }
        bool client = mode != "server";
        bytes peer;
        auto trust = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        if (client) {
            peer = read_bytes("peer");
            trust = peer_trust(ctx, certificate_loader::load(ctx, peer).value(), true);
        }
        auto leaf = certificate_loader::load(ctx, read_bytes("leaf")).value().copy_with_private_key(key).value();
        certificate_collection extra(ctx);
        read_store(ctx, "issuer", extra);
        auto context = tls::certificate_context::create(leaf, std::move(extra), true, std::move(trust)).value();
        auto binding = tls::openssl::binding::prepare(context, client ? tls::role::client : tls::role::server).value();
        if (!client) check_server_peer(ctx, outbound, binding, version, leaf.raw_data());
        compare_managed(binding, client, false, version, "service.test", peer, mode == "anonymous-client");
    }
}

#ifdef TEST_WINDOWS_TLS
void check_windows_tls(const provider_context& client)
{
    const bool windows_client = client.selected_provider() == provider::cng;
    auto windows = provider_context::create(provider::cng).value();
    auto openssl = provider_context::create(provider::openssl).value();
    auto named = crypto::private_key::open_persisted(windows, crypto::key_storage_location::current_user,
        read_text("name")).value();
    certificate_collection certificates(windows), identities(windows);
    read_store(windows, "windows", certificates);
    for (const auto& cert : certificates) (void)identities.add(cert.copy_with_private_key(named).value()).value();
    auto key = windows_client ? crypto::private_key::generate_rsa(openssl, 2048).value() :
        crypto::private_key::generate_ec(openssl, crypto::ec_curve::nist_p256).value();
    send("spki", key.public_key().value().export_subject_public_key_info());
    auto root = certificate_loader::load(windows, read_bytes("root")).value();
    tls::selection_policy policy{windows_client ? tls::role::client : tls::role::server};
    policy.trust = peer_trust(windows, root, true);
    auto selected = tls::certificate_selector::select<tls::schannel::binding>(identities, policy).value();
    if (!selected.errors.empty()) throw std::bad_expected_access<error>(selected.errors.front().reason);
    if (selected.candidates.empty()) throw std::runtime_error("No usable TLS identities");
    std::cout << "count=" << selected.candidates.size() << std::endl;
    for (const auto& candidate : selected.candidates) send("ranked", candidate.identity.raw_data());
    tls::certificate_inputs inputs{certificate_collection(windows), {}, policy.trust};
    (void)inputs.identities.add(identities.at(0)).value();
    const auto original = inputs.identities;
    auto provider = tls::certificate_provider<tls::schannel::binding>::create([&] { return inputs; }, policy.usage).value();
    inputs.identities = identities;
    if (provider.refresh().value() != tls::refresh_status::replaced ||
        provider.refresh().value() != tls::refresh_status::unchanged) {
        throw std::runtime_error("Schannel renewal refresh");
    }
    const auto renewal = selected.candidates.front().identity.raw_data();
    if (!windows_client) {
        auto server = provider.current().value();
        check_system_refresh(openssl, key, server->credentials, renewal);
    }

    bool using_original = false;
    for (;;) {
        auto protocol = read_text("protocol");
        if (protocol.empty()) return;
        auto version = tls_version(protocol);
        auto generation = read_text("generation");
        if (generation != "original" && generation != "renewal") throw std::runtime_error("Unknown TLS generation");
        const bool want_original = generation == "original";
        if (using_original != want_original) {
            using_original = want_original;
            inputs.identities = using_original ? original : identities;
            if (provider.refresh().value() != tls::refresh_status::replaced) throw std::runtime_error("Schannel rotation");
        }
        auto active = provider.current().value();
        auto der = using_original ? original.at(0).raw_data() : renewal;
        if (!std::ranges::equal(der, active->identity.raw_data())) throw std::runtime_error("Wrong Schannel generation");
        auto anchor = certificate_loader::load(openssl, der).value();
        auto authentication = read_text("authentication");
        const bool mutual = authentication == "mutual";
        const bool optional = windows_client && authentication == "optional";
        if (!mutual && !optional && authentication != "one-way") throw std::runtime_error("Unknown TLS authentication");
        auto host = read_text("host");
        auto callback = read_policy();
        auto trust = read_text("trust");
        if (trust != "both" && trust != "server" && trust != "client") throw std::runtime_error("Unknown TLS trust");
        bool trusted = trust != (windows_client ? "client" : "server");
        auto ssl_trust = peer_trust(openssl, anchor, trust != (windows_client ? "server" : "client"));
        auto leaf = certificate_loader::load(openssl, read_bytes("leaf")).value().copy_with_private_key(key).value();
        certificate_collection extra(openssl);
        read_store(openssl, "issuer", extra);
        auto context = tls::certificate_context::create(leaf, std::move(extra), true, std::move(ssl_trust)).value();
        auto binding = tls::openssl::binding::prepare(context, windows_client ? tls::role::server : tls::role::client).value();
        std::optional<tls::schannel::binding> alternate;
        if (windows_client && !mutual) {
            alternate = tls::schannel::binding::prepare_client(peer_trust(windows, root, trusted)).value();
        } else if (!trusted) {
            auto untrusted = tls::certificate_context::create(active->identity, {}, true, peer_trust(windows, root, false));
            alternate = tls::schannel::binding::prepare(untrusted.value(), policy.usage).value();
        }
        openssl_endpoint native(binding, !windows_client, mutual, version, host.c_str(), der, optional);
        tls::peer_validation_result peer;
        auto outcome = negotiate(native, alternate ? *alternate : active->credentials, windows_client, mutual,
            host.c_str(), &peer, std::move(callback));
        std::cout << "native=" << outcome << std::endl;
        if (!outcome.starts_with("openssl-")) {
            if ((windows_client || mutual) && (!peer.certificate ||
                !std::ranges::equal(peer.certificate->raw_data(), leaf.raw_data()))) {
                throw std::runtime_error("Schannel verified a different peer certificate");
            }
            send_validation(peer);
        }
        compare_managed(binding, !windows_client, mutual, version, host.c_str(), der, false, optional);
    }
}
#endif
