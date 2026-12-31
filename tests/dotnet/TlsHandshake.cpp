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
    std::unique_ptr<SSL, decltype(&SSL_free)> session;
    std::string_view status = "pending";
    int version;
    byte_view expected;

    openssl_endpoint(const tls::openssl::binding& binding, bool client, bool mutual, int protocol,
        const char* host, byte_view peer)
        : session(SSL_new(binding.native_handle()), SSL_free), version(protocol),
          expected(client || mutual ? peer : byte_view{})
    {
        auto ssl = session.get();
        if (!ssl || SSL_set_min_proto_version(ssl, version) != 1 || SSL_set_max_proto_version(ssl, version) != 1) {
            throw std::runtime_error("OpenSSL protocol setup");
        }
        SSL_set_bio(ssl, BIO_new(BIO_s_mem()), BIO_new(BIO_s_mem()));
        if (!SSL_get_rbio(ssl) || !SSL_get_wbio(ssl)) throw std::runtime_error("OpenSSL memory BIO");
        if (client) {
            SSL_set_connect_state(ssl);
            if (X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl), host, 0) != 1) throw std::runtime_error("TLS host");
        } else {
            SSL_set_accept_state(ssl);
            if (SSL_set_num_tickets(ssl, 0) != 1) throw std::runtime_error("TLS ticket setup");
            if (mutual) SSL_set_verify(ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
        }
    }

    void feed(byte_view input)
    {
        if (input.empty()) return;
        std::size_t written = 0;
        if (BIO_write_ex(SSL_get_rbio(session.get()), input.data(), input.size(), &written) != 1 ||
            written != input.size()) throw std::runtime_error("TLS input");
    }

    bytes step(byte_view input)
    {
        feed(input);
        auto ssl = session.get();
        ERR_clear_error();
        int rc = SSL_do_handshake(ssl);
        if (rc == 1) {
            if (SSL_version(ssl) != version || SSL_get_verify_result(ssl) != X509_V_OK) {
                throw std::runtime_error("Unexpected negotiated TLS version or peer status");
            }
            auto peer = SSL_get0_peer_certificate(ssl);
            if (peer) {
                bytes encoded(expected.size());
                auto out = reinterpret_cast<unsigned char*>(encoded.data());
                if (i2d_X509(peer, nullptr) != static_cast<int>(encoded.size()) ||
                    i2d_X509(peer, &out) != static_cast<int>(encoded.size()) || !std::ranges::equal(encoded, expected)) {
                    throw std::runtime_error("Unexpected TLS peer certificate");
                }
            } else if (!expected.empty()) throw std::runtime_error("Missing TLS peer certificate");
            status = "accepted";
        } else if (SSL_get_error(ssl, rc) != SSL_ERROR_WANT_READ) {
            auto error = SSL_get_verify_result(ssl);
            if (error == X509_V_ERR_HOSTNAME_MISMATCH) status = "openssl-name";
            else if (error == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) status = "openssl-trust";
            else throw std::runtime_error(std::format("Unexpected OpenSSL handshake error: {} ({})", ERR_peek_last_error(), error));
            ERR_clear_error();
        }
        auto bio = SSL_get_wbio(ssl);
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
        if (status != "accepted" || SSL_read(session.get(), &value, 1) != 1 || value != 42) {
            throw std::runtime_error("TLS application record mismatch");
        }
    }
};

#ifdef TEST_WINDOWS_TLS
std::string_view negotiate(openssl_endpoint& ssl, const tls::schannel::binding& binding,
    bool windows_client, bool mutual, const char* host)
{
    tests::schannel_endpoint windows;
    bytes token;
    for (int round = 0; round < 32; ++round) {
        if (round && token.empty()) break;
        const bool from_windows = (round % 2 == 0) == windows_client;
        if (from_windows) {
            token = windows.step(binding.native_handle(), windows_client, mutual, std::move(token), host);
        } else {
            token = ssl.step(token);
            if (ssl.status.starts_with("openssl-")) return ssl.status;
        }
        if (windows.complete && ssl.status == "accepted") {
            if ((windows_client || mutual) && !binding.verify_peer(windows.handle, windows_client ? host : "").value()) {
                return "windows-rejected";
            }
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
    int version, const char* host, byte_view peer, bool omit_client_certificate = false)
{
    for (auto mode : {"default", "diagnostic"}) {
        std::cout << "mode=" << mode << std::endl;
        openssl_endpoint endpoint(binding, client, mutual, version, host, peer);
        if (omit_client_certificate) SSL_certs_clear(endpoint.session.get());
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

#ifdef TEST_WINDOWS_TLS
void check_system_refresh(const provider_context& ctx, const crypto::private_key& key,
    const tls::schannel::binding& server, byte_view server_der)
{
    using namespace std::chrono;
    auto request = certificate_request::create("CN=SSC Client", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
    auto now = floor<seconds>(system_clock::now());
    tls::certificate_inputs inputs{certificate_collection(ctx)};
    (void)inputs.identities.add(request.create_self_signed(now - hours(1), now + hours(1)).value()).value();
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
    auto provider = tls::certificate_provider<tls::schannel::binding>::create([&] { return inputs; }, policy.usage).value();
    inputs.identities = identities;
    if (provider.refresh().value() != tls::refresh_status::replaced ||
        provider.refresh().value() != tls::refresh_status::unchanged) {
        throw std::runtime_error("Schannel renewal refresh");
    }
    auto preferred = provider.current().value();
    auto der = preferred->identity.raw_data();
    if (!std::ranges::equal(der, selected.candidates.front().identity.raw_data())) {
        throw std::runtime_error("Schannel refresh did not publish the preferred renewal");
    }
    auto anchor = certificate_loader::load(openssl, der).value();
    if (!windows_client) check_system_refresh(openssl, key, preferred->credentials, der);

    for (;;) {
        auto protocol = read_text("protocol");
        if (protocol.empty()) return;
        auto version = tls_version(protocol);
        auto authentication = read_text("authentication");
        if (authentication != "mutual" && authentication != "one-way") throw std::runtime_error("Unknown TLS authentication");
        const bool mutual = authentication == "mutual";
        auto host = read_text("host");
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
            auto untrusted = tls::certificate_context::create(preferred->identity, {}, true, peer_trust(windows, root, false));
            alternate = tls::schannel::binding::prepare(untrusted.value(), policy.usage).value();
        }
        openssl_endpoint native(binding, !windows_client, mutual, version, host.c_str(), der);
        auto outcome = negotiate(native, alternate ? *alternate : preferred->credentials, windows_client, mutual, host.c_str());
        std::cout << "native=" << outcome << std::endl;
        compare_managed(binding, !windows_client, mutual, version, host.c_str(), der);
    }
}
#endif
