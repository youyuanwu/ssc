#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <schannel.h>
#include <wincrypt.h>

import std;
import ssc.tls.schannel;
import ssc.tests.schannel;
import ssc.tests.tls_policy;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
using tls::schannel::binding;
using tls::schannel::verification_context;
using tls::role;
using crypto::private_key;
using crypto::signature_scheme;
using cert_owner = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;

static_assert(!std::is_copy_constructible_v<binding> && std::is_nothrow_move_constructible_v<binding>);
static_assert(!std::is_copy_constructible_v<verification_context> && std::is_nothrow_move_constructible_v<verification_context>);

static std::string key_name()
{
    std::array<std::uint64_t, 2> id;
    ssc::random::fill(std::as_writable_bytes(std::span(id))).value();
    return std::format("SSC-Test-{:016x}{:016x}", id[0], id[1]);
}

struct test_key {
    private_key key;
    ~test_key()
    {
        auto deleted = key.delete_persisted();
        if (!deleted) {
            std::cerr << "Test key cleanup failed: " << deleted.error().operation << '\n';
            std::terminate();
        }
    }
};

static certificate make_cert(const private_key& key, std::string_view subject, const char* purpose = nullptr,
    std::optional<key_usage_flags> flags = {}, std::chrono::seconds lifetime = std::chrono::hours(1),
    std::vector<std::string> names = {})
{
    using namespace std::chrono;
    auto scheme = key.public_key().value().key_size().value() == 256 ?
        signature_scheme::ecdsa_p256_sha256 : signature_scheme::rsa_pkcs1_sha256;
    auto request = certificate_request::create(subject, key, scheme).value();
    if (purpose) request.add_extension(enhanced_key_usage{{purpose}}, false).value();
    else request.add_extension(basic_constraints{true}, true).value();
    auto usage = flags.value_or(purpose ? key_usage_flags::digital_signature : key_usage_flags::key_cert_sign);
    request.add_extension(key_usage{usage}, true).value();
    if (!names.empty()) request.add_extension(subject_alternative_name{std::move(names)}, false).value();
    auto now = floor<seconds>(system_clock::now());
    return request.create_self_signed(now - hours(1), now + lifetime).value();
}

static bytes encode(LPCSTR type, const void* object)
{
    DWORD size = 0;
    auto write = [&](BYTE* out) {
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, type, object, CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG,
            nullptr, out, &size)) throw std::system_error(GetLastError(), std::system_category(), "CryptEncodeObjectEx");
    };
    write(nullptr);
    bytes output(size);
    write(reinterpret_cast<BYTE*>(output.data()));
    return output;
}

static bytes application_policy(std::string oid)
{
    CERT_POLICY_INFO policy{oid.data()};
    CERT_POLICIES_INFO policies{1, &policy};
    return encode(X509_CERT_POLICIES, &policies);
}

// Reissue public test certificates without exporting the subject's private key.
static certificate issue(const provider_context& ctx, const certificate& subject, const certificate& issuer,
    bytes application = {})
{
    auto decode = [](const certificate& cert) {
        auto der = cert.raw_data();
        cert_owner value(CertCreateCertificateContext(X509_ASN_ENCODING,
            reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size())), CertFreeCertificateContext);
        if (!value) throw std::system_error(GetLastError(), std::system_category(), "CertCreateCertificateContext");
        return value;
    };
    auto leaf = decode(subject);
    auto parent = decode(issuer);
    auto info = *leaf->pCertInfo;
    info.Issuer = parent->pCertInfo->Subject;
    std::vector<CERT_EXTENSION> extensions(info.rgExtension, info.rgExtension + info.cExtension);
    auto oid = std::to_array(szOID_APPLICATION_CERT_POLICIES);
    if (!application.empty()) {
        extensions.push_back({oid.data(), FALSE,
            {static_cast<DWORD>(application.size()), reinterpret_cast<BYTE*>(application.data())}});
        info.cExtension = static_cast<DWORD>(extensions.size());
        info.rgExtension = extensions.data();
    }
    auto tbs = encode(X509_CERT_TO_BE_SIGNED, &info);
    auto signature = issuer.get_private_key().value().sign(signature_scheme::rsa_pkcs1_sha256, tbs).value();
    CERT_SIGNED_CONTENT_INFO signed_cert{
        {static_cast<DWORD>(tbs.size()), reinterpret_cast<BYTE*>(tbs.data())}, info.SignatureAlgorithm,
        {static_cast<DWORD>(signature.size()), reinterpret_cast<BYTE*>(signature.data()), 0}};
    return certificate_loader::load(ctx, encode(X509_CERT, &signed_cert)).value()
        .copy_with_private_key(subject.get_private_key().value()).value();
}

static tls::certificate_trust trust(const provider_context& ctx, const certificate& cert)
{
    auto store = certificate_store::open_memory(ctx).value();
    store.add(certificate_loader::load(ctx, cert.raw_data()).value()).value();
    return tls::certificate_trust::create_for_x509_store(store).value();
}

struct connection {
    tests::schannel_endpoint client, server;

    connection(const binding& outbound, const binding& inbound, bool mutual)
        : client(outbound, true, false), server(inbound, false, mutual) { negotiate(); }

    connection(const verification_context& outbound, const binding& inbound, bool mutual)
        : client(outbound), server(inbound, false, mutual) { negotiate(); }

    connection(const binding& outbound, const verification_context& inbound)
        : client(outbound, true, false), server(inbound) { negotiate(); }

    connection(const verification_context& outbound, const verification_context& inbound)
        : client(outbound), server(inbound) { negotiate(); }

    void negotiate()
    {
        bytes token;
        for (int i = 0; i < 32; ++i) {
            const bool sending = i % 2 == 0;
            auto& side = sending ? client : server;
            if (side.complete || (i && token.empty())) break;
            token = side.step(std::move(token));
            if (client.complete && server.complete) {
                if (!token.empty()) (sending ? server : client).receive_ticket(std::move(token));
                return;
            }
        }
        throw std::runtime_error("SSPI handshake stalled");
    }

    bool transfer_byte()
    {
        auto record = client.encrypt_byte();
        SecBuffer received[4]{{static_cast<ULONG>(record.size()), SECBUFFER_DATA, record.data()}};
        SecBufferDesc input{SECBUFFER_VERSION, 4, received};
        auto status = DecryptMessage(&server.handle, &input, 0, nullptr);
        if (status) throw std::system_error(status, std::system_category(), "DecryptMessage");
        return received[1].BufferType == SECBUFFER_DATA && received[1].cbBuffer == 1 &&
            *static_cast<std::byte*>(received[1].pvBuffer) == std::byte{42};
    }
};

int main(int argc, char** argv)
{
    using namespace boost::ut;
    const auto ctx = provider_context::create(provider::cng).value();
    "schannel_rejects_ephemeral_keys_invalid_roles_and_wrong_providers"_test = [&] {
        auto ephemeral = [&](const provider_context& provider) {
            auto key = private_key::generate_rsa(provider, 2048).value();
            auto cert = make_cert(key, "CN=service.test", enhanced_key_usage::server_auth);
            return tls::certificate_context::create(cert).value();
        };
        auto context = ephemeral(ctx);
        auto denied = binding::prepare(context, role::server);
        expect(!denied && denied.error().code == errc::not_supported);
        certificate_collection identities(ctx);
        (void)identities.add(context.target_certificate()).value();
        auto skipped = tls::certificate_selector::select<binding>(identities, {role::server}).value();
        expect(skipped.candidates.empty() && skipped.errors.size() == 1u &&
            skipped.errors.front().reason.code == errc::not_supported);
        auto invalid = binding::prepare(context, static_cast<role>(-1));
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        auto wrong_role = binding::prepare(context, role::client);
        expect(!wrong_role && wrong_role.error().code == crypto::key_errc::incompatible_key);
        auto restricted = make_cert(private_key::generate_rsa(ctx, 2048).value(), "CN=service.test",
            enhanced_key_usage::any, key_usage_flags::data_encipherment);
        auto wrong_usage = binding::prepare(tls::certificate_context::create(restricted).value(), role::server);
        expect(!wrong_usage && wrong_usage.error().code == crypto::key_errc::incompatible_key);
        if (provider_context::available(provider::openssl)) {
            auto other = provider_context::create(provider::openssl).value();
            auto wrong = binding::prepare(ephemeral(other), role::server);
            expect(!wrong && wrong.error().code == errc::provider_mismatch);
        }
        auto client = binding::prepare_client().value();
        CtxtHandle invalid_session{};
        SecInvalidateHandle(&invalid_session);
        auto failed = client.verify_peer(invalid_session, "service.test");
        expect(!failed && failed.error().source == error_source::sspi && failed.error().native_code != 0);
    };

    "anonymous_clients_check_both_trust_snapshot_limits_before_acquiring_credentials"_test = [&] {
        auto key = private_key::generate_rsa(ctx, 2048).value();
        auto cert = make_cert(key, "CN=SSC Trust");
        auto prepare = [&](const certificate& entry, std::size_t count) {
            certificate_collection anchors(ctx);
            anchors.add_range(std::vector<certificate>(count, entry)).value();
            return binding::prepare_client(tls::certificate_trust::create_for_x509_collection(std::move(anchors)));
        };
        constexpr certificate_collection_limits limits;
        expect(prepare(cert, limits.max_certificates).has_value());
        auto excessive_count = prepare(cert, limits.max_certificates + 1);
        expect(!excessive_count && excessive_count.error().code == errc::limit_exceeded);

        auto request = certificate_request::create("CN=SSC Large", key, signature_scheme::rsa_pkcs1_sha256).value();
        request.add_extension(crl_distribution_points{{std::string(32768, 'a')}}, false).value();
        auto large = request.create_self_signed({}, {}).value();
        auto fitting = limits.max_input_bytes / large.raw_data().size();
        expect(fitting < limits.max_certificates) << fatal;
        expect(prepare(large, fitting).has_value());
        auto excessive_size = prepare(large, fitting + 1);
        expect(!excessive_size && excessive_size.error().code == errc::limit_exceeded);
    };

    "schannel_verification_requires_valid_client_options_and_a_completed_handshake"_test = [&] {
        auto client = binding::prepare_client().value();
        expect(!client.begin_verification(tls::ssl_server_authentication_options{}));
        for (auto host : {"", "...", "bad name", "a..b", "[2001:db8::1", "2001:db8::1%3", "fe80::1%eth0"}) {
            auto invalid = client.begin_verification(tls::ssl_client_authentication_options{host});
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        tls::ssl_client_authentication_options options{"service.test.."};
        auto session = client.begin_verification(options).value();
        auto moved = std::move(session);
        expect(!session.native_handle() && !session.credential_handle());
        expect(moved.target_name() == L"service.test");
        expect(!moved.verify_remote_certificate());
        tests::schannel_endpoint endpoint(moved);
        expect(!endpoint.step({}).empty());
        auto early = moved.verify_remote_certificate();
        expect(!early && early.error().code == errc::invalid_state);
        auto& policy = options.certificate_chain_policy.emplace(ctx);
        policy.application_policy = {"invalid"};
        expect(!client.begin_verification(options));
        policy.application_policy.clear();
        policy.verification_time = std::chrono::sys_days{std::chrono::year{1949}/1/1};
        expect(!client.begin_verification(options));
    };

    if (argc == 1) return 0;
    if (argc != 2 || std::string_view(argv[1]) != "--windows-keys") return 2;
    "schannel_negotiates_one_way_and_mutual_tls_with_disposable_user_keys"_test = [&] {
        constexpr auto user = crypto::key_storage_location::current_user;
        test_key rsa{private_key::create_persisted_rsa(ctx, user, key_name(), 2048).value()};
        test_key ec{private_key::create_persisted_ec(ctx, user, key_name(), crypto::ec_curve::nist_p256).value()};
        auto root = make_cert(private_key::generate_rsa(ctx, 2048).value(), "CN=SSC TLS Root");
        auto issuer = issue(ctx, make_cert(private_key::generate_rsa(ctx, 2048).value(), "CN=SSC TLS CA",
            nullptr, key_usage_flags::key_cert_sign | key_usage_flags::crl_sign, -std::chrono::minutes(10)), root);
        auto client_cert = make_cert(ec.key, "CN=SSC TLS Client", enhanced_key_usage::client_auth);
        {
            auto outbound = binding::prepare_client().value();
            auto verify = [&](const binding& inbound, tls::ssl_client_authentication_options options) {
                auto client = outbound.begin_verification(std::move(options)).value();
                auto server = inbound.begin_verification(tls::ssl_server_authentication_options{}).value();
                connection session(client, server);
                auto peer = client.verify_remote_certificate().value();
                expect(server.verify_remote_certificate().value().accepted);
                if (peer.accepted) expect(session.transfer_byte());
                return peer;
            };
            auto trusts_both = [](const certificate&, const chain_policy&) { return true; };
            tests::check_anchor_rollover(rsa.key, ec.key, trusts_both, [&](const certificate& identity, tls::ssl_client_authentication_options options) {
                auto server = binding::prepare(tls::certificate_context::create(identity).value(), role::server).value();
                return verify(server, std::move(options));
            });

            auto leaf = issue(ctx, make_cert(rsa.key, "CN=service.test", enhanced_key_usage::server_auth,
                key_usage_flags::digital_signature, std::chrono::hours(1), {"service.test", "renewal.test"}), issuer);
            certificate_collection candidates(ctx);
            (void)candidates.add(issuer).value();
            (void)candidates.add(root).value();
            auto context = tls::certificate_context::create(leaf, candidates, true, trust(ctx, client_cert)).value();
            expect(context.intermediate_certificates().size() == 2u) << "selected chain";
            auto missing = binding::prepare(context, role::server);
            expect(!missing && missing.error().code == errc::not_supported);
            candidates.remove(root).value();
            auto partial = tls::certificate_context::create(leaf, candidates).value();
            auto missing_last = binding::prepare(partial, role::server);
            expect(!missing_last && missing_last.error().code == errc::not_supported);

            // Only send the leaf. Supply the intermediate to the verifier, never a Windows CA store.
            auto inbound = binding::prepare(tls::certificate_context::create(leaf).value(), role::server).value();
            tests::check_peer_policies(leaf, issuer, root, [&](tls::ssl_client_authentication_options options) {
                return verify(inbound, std::move(options));
            });
        }
        bytes expected;
        auto inbound = [&] {
            auto leaf = issue(ctx, make_cert(rsa.key, "CN=service.test", enhanced_key_usage::server_auth), root);
            expected = leaf.export_der();
            auto ephemeral = private_key::generate_rsa(ctx, 2048).value();
            auto request = certificate_request::create("CN=service.test", ephemeral, signature_scheme::rsa_pkcs1_sha256).value();
            auto newer = request.create_self_signed(leaf.not_before().value(), leaf.not_after().value() + std::chrono::days(1)).value();
            certificate_collection identities(ctx);
            identities.add_range(std::array{newer, leaf}).value();
            tls::selection_policy policy;
            policy.trust = trust(ctx, client_cert);
            (void)policy.additional_certificates.add(root).value();
            auto chosen = tls::certificate_selector::select<binding>(identities, policy).value();
            expect(chosen.candidates.size() == 1u && chosen.candidates.front().index == 1u) << fatal;
            expect(chosen.errors.size() == 1u && chosen.errors.front().index == 0u &&
                chosen.errors.front().reason.code == errc::not_supported);
            return std::move(chosen.candidates.front().credentials);
        }();
        auto outbound = binding::prepare_client(trust(ctx, root)).value();
        auto moved = std::move(outbound);
        expect(outbound.native_handle() == nullptr);
        {
            auto check = [&](const certificate& cert, std::string_view host) {
                auto context = tls::certificate_context::create(cert).value();
                auto server = binding::prepare(context, role::server).value();
                connection session(moved, server, false);
                return moved.verify_peer(session.client.handle, host).value();
            };
            auto wildcard = issue(ctx, make_cert(rsa.key, "CN=*.example.test", enhanced_key_usage::server_auth), root);
            expect(check(wildcard, "service.example.test")) << "Windows SSL wildcard CN";
            expect(!check(wildcard, "service.other.test"));
            auto request = certificate_request::create("CN=192.0.2.1", rsa.key, signature_scheme::rsa_pkcs1_sha256).value();
            request.add_extension(subject_alternative_name{{"service.example.test"}}, false).value();
            auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
            auto subject = request.create_self_signed(now - std::chrono::hours(1), now + std::chrono::hours(1)).value();
            auto ip = issue(ctx, subject, root);
            expect(!check(ip, "192.0.2.1")) << "Windows SSL DNS SAN and IP CN";
            expect(check(ip, "service.example.test"));
            auto client_only = issue(ctx, subject, root, application_policy(enhanced_key_usage::client_auth));
            auto denied = binding::prepare(tls::certificate_context::create(client_only).value(), role::server);
            expect(!denied && denied.error().code == crypto::key_errc::incompatible_key) << "application policy without EKU";
        }
        {
            using eku = enhanced_key_usage;
            auto prepare = [&](const char* purpose, bytes application) {
                auto cert = issue(ctx, make_cert(rsa.key, "CN=service.test", purpose), root, std::move(application));
                return binding::prepare(tls::certificate_context::create(cert).value(), role::server);
            };
            auto allowed = prepare(eku::client_auth, application_policy(eku::server_auth));
            expect(allowed.has_value()) << fatal;
            connection session(moved, *allowed, false);
            expect(moved.verify_peer(session.client.handle, "service.test").value()) << "application policy overrides client EKU";
            auto denied = prepare(eku::server_auth, application_policy(eku::client_auth));
            expect(!denied && denied.error().code == crypto::key_errc::incompatible_key) << "application policy denies server";
            auto malformed = prepare(eku::server_auth, {std::byte{5}, std::byte{0}});
            expect(!malformed && malformed.error().code == certificate_errc::invalid_extension);
            expect(prepare(eku::any, {}).has_value());
        }
        connection one_way(moved, inbound, false);
        PCCERT_CONTEXT remote = nullptr;
        expect(QueryContextAttributesW(&one_way.client.handle, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote) == 0) << fatal;
        cert_owner peer(remote, CertFreeCertificateContext);
        expect(std::ranges::equal(std::as_bytes(std::span(peer->pbCertEncoded, peer->cbCertEncoded)), expected));
        expect(moved.verify_peer(one_way.client.handle, "service.test").value()) << "one way server";
        expect(moved.verify_peer(one_way.client.handle, "service.test.").value()) << "trailing dot on CN";
        auto invalid_host = moved.verify_peer(one_way.client.handle, std::string_view("service.test\0other", 18));
        expect(!invalid_host && invalid_host.error().code == errc::invalid_argument);
        expect(!moved.verify_peer(one_way.client.handle, "other.test").value());
        auto missing_host = moved.verify_peer(one_way.client.handle);
        expect(!missing_host && missing_host.error().code == errc::invalid_argument);
        expect(!inbound.verify_peer(one_way.server.handle).value());

        auto empty = tls::certificate_trust::create_for_x509_collection(certificate_collection(ctx));
        auto untrusted = binding::prepare_client(empty).value();
        connection rejected(untrusted, inbound, false);
        expect(!untrusted.verify_peer(rejected.client.handle, "service.test").value());
        auto system = binding::prepare_client().value();
        connection unknown(system, inbound, false);
        expect(!system.verify_peer(unknown.client.handle, "service.test").value());

        auto context = tls::certificate_context::create(client_cert, {}, true, trust(ctx, root)).value();
        auto authenticated = binding::prepare(context, role::client).value();
        connection mutual(authenticated, inbound, true);
        expect(authenticated.verify_peer(mutual.client.handle, "service.test").value()) << "mutual server";
        expect(inbound.verify_peer(mutual.server.handle).value()) << "mutual client";
        auto replacement = binding::prepare(context, role::server);
        expect(!replacement && replacement.error().code == crypto::key_errc::incompatible_key);
        expect(mutual.transfer_byte()) << "after failed replacement";

        auto first = issue(ctx, make_cert(rsa.key, "CN=service.test", enhanced_key_usage::server_auth), root);
        auto renewal = issue(ctx, make_cert(rsa.key, "CN=service.test", enhanced_key_usage::server_auth,
            {}, std::chrono::hours(2)), root);
        for (bool require_client : {false, true}) {
            tests::check_reconnects<binding>(first, renewal, root, client_cert, require_client,
                [](const verification_context& client, const verification_context& server, bool) {
                    // Schannel completes negotiation before the application certificate decision.
                    auto session = std::make_unique<connection>(client, server);
                    expect(!session->client.resumed() && !session->server.resumed());
                    return [session = std::move(session)] { return session->transfer_byte(); };
                });
            auto raw = require_client ? binding::prepare(context, role::client).value() :
                binding::prepare_client(trust(ctx, root)).value();
            auto reconnect = [&] {
                connection session(raw, inbound, require_client);
                expect(raw.verify_peer(session.client.handle, "service.test").value());
                if (require_client) expect(inbound.verify_peer(session.server.handle).value());
                expect(session.transfer_byte());
                auto resumed = session.client.resumed();
                expect(resumed == session.server.resumed());
                return resumed;
            };
            expect(!reconnect()) << "fresh raw credentials";
            expect(reconnect()) << "raw reconnect control requires Schannel session caching";
            {
                auto client = raw.begin_verification(tls::ssl_client_authentication_options{"service.test"}).value();
                connection session(client, inbound, require_client);
                expect(!session.client.resumed() && !session.server.resumed());
                expect(client.verify_remote_certificate().value().accepted);
                if (require_client) expect(inbound.verify_peer(session.server.handle).value());
                expect(session.transfer_byte());
            }
            {
                auto server = inbound.begin_verification(tls::ssl_server_authentication_options{require_client}).value();
                connection session(raw, server);
                expect(!session.client.resumed() && !session.server.resumed());
                expect(raw.verify_peer(session.client.handle, "service.test").value());
                auto peer = server.verify_remote_certificate().value();
                expect(peer.accepted && peer.certificate.has_value() == require_client);
                expect(session.transfer_byte());
            }
        }

        using enum tls::validation_stage_status;
        using errors = tls::ssl_policy_errors;
        tls::ssl_server_authentication_options required{true};
        tls::ssl_client_authentication_options options{"service.test."};
        int calls = 0;
        options.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
            ++calls;
            return peer.errors == errors::none && peer.chain && peer.chain->trusted && peer.certificate &&
                !peer.certificate->has_private_key() && std::ranges::equal(peer.certificate->raw_data(), expected);
        };
        required.remote_certificate_validation_callback = [](const auto&) { return false; };
        auto optional = required;
        optional.client_certificate_required = false;
        int absent_calls = 0;
        optional.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
            ++absent_calls;
            return !peer.certificate && !peer.chain && peer.errors == errors::remote_certificate_not_available;
        };
        tls::peer_validation_result retained;
        for (int i = 1; i <= 2; ++i) {
            auto client = authenticated.begin_verification(options).value();
            auto server = inbound.begin_verification(required).value();
            connection session(client, server);
            retained = client.verify_remote_certificate().value();
            expect(retained.accepted && retained.stages.name == passed && retained.stages.callback == passed);
            expect(client.verify_remote_certificate().value().accepted && calls == i);
            auto denied = server.verify_remote_certificate().value();
            expect(!denied.accepted && denied.errors == errors::none && denied.stages.callback == failed);
            expect(denied.stages.name == not_requested && denied.chain->trusted);
        }
        expect(retained.chain->trusted && std::ranges::equal(retained.certificate->raw_data(), expected));
        {
            auto client = moved.begin_verification(options).value();
            auto server = inbound.begin_verification(optional).value();
            connection session(client, server);
            auto peer = server.verify_remote_certificate().value();
            expect(peer.accepted && !peer.certificate && !peer.chain && peer.errors == errors::remote_certificate_not_available);
            expect(server.verify_remote_certificate().value().accepted && absent_calls == 1);
            expect(client.verify_remote_certificate().value().accepted && session.transfer_byte());
        }
        {
            auto request = optional;
            request.client_certificate_required = true;
            auto client = moved.begin_verification(tls::ssl_client_authentication_options{"service.test"}).value();
            auto server = inbound.begin_verification(request).value();
            connection session(client, server);
            auto peer = server.verify_remote_certificate().value();
            expect(peer.accepted && !peer.certificate && peer.errors == errors::remote_certificate_not_available);
            expect(server.verify_remote_certificate().value().accepted && absent_calls == 2);
            expect(client.verify_remote_certificate().value().accepted && session.transfer_byte());
        }
        auto verify = [&](tls::ssl_client_authentication_options settings) {
            auto client = moved.begin_verification(std::move(settings)).value();
            auto server = inbound.begin_verification(optional).value();
            connection session(client, server);
            auto peer = client.verify_remote_certificate();
            (void)client.verify_remote_certificate();
            return peer;
        };
        options.target_host = "wrong.test";
        auto wrong = verify(options).value();
        expect(!wrong.accepted && wrong.errors == errors::remote_certificate_name_mismatch && wrong.chain->trusted);
        expect(wrong.stages.name == failed && wrong.stages.path == passed && wrong.stages.callback == failed);
        auto& policy = options.certificate_chain_policy.emplace(ctx);
        policy.trust_mode = chain_trust_mode::custom_root_trust;
        auto both = verify(options).value();
        expect(!both.accepted && both.errors == (errors::remote_certificate_name_mismatch | errors::remote_certificate_chain_errors));
        expect(both.stages.name == failed && both.stages.path == failed && !both.chain->trusted);
        auto override_errors = options;
        int overrides = 0;
        override_errors.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
            ++overrides;
            return peer.errors == both.errors && peer.chain && !peer.chain->trusted && peer.stages.callback == incomplete;
        };
        auto overridden = verify(override_errors).value();
        expect(overridden.accepted && overrides == 1 && overridden.errors == both.errors && !overridden.chain->trusted);
        options.target_host = "service.test";
        (void)policy.custom_trust_store.add(root).value();
        policy.application_policy = {enhanced_key_usage::client_auth};
        auto purpose = verify(options).value();
        expect(!purpose.accepted && purpose.stages.purpose == failed && purpose.stages.name == passed);
        policy.application_policy.clear();
        policy.revocation_mode = revocation_mode::offline;
        auto missing_crl = verify(options).value();
        expect(!missing_crl.accepted && missing_crl.stages.revocation == failed && missing_crl.stages.path == passed);
        expect(calls == 7);
        policy.revocation_mode = revocation_mode::no_check;
        auto rollover = options;
        rollover.target_host = "old.test";
        rollover.additional_target_hosts = {"service.test", "other.test", "SERVICE.TEST."};
        const std::vector<std::size_t> indices{1, 3};
        rollover.remote_certificate_validation_callback = [&](const tls::peer_validation_context& peer) {
            return peer.errors == errors::none && std::ranges::equal(peer.matched_target_indices, indices);
        };
        auto pending = moved.begin_verification(rollover).value();
        expect(pending.target_name() == L"old.test");
        auto matched = verify(rollover).value();
        expect(matched.accepted && matched.matched_target_indices == indices);
        rollover.additional_target_hosts.push_back("...");
        expect(!moved.begin_verification(rollover));
        options.remote_certificate_validation_callback = [&](const auto&) -> result<bool> {
            ++calls;
            throw std::runtime_error("test");
        };
        auto thrown = verify(options);
        expect(!thrown && thrown.error().code == errc::provider_failure && calls == 8);

        tls::certificate_inputs inputs{certificate_collection(ctx), {}, trust(ctx, root)};
        (void)inputs.identities.add(client_cert).value();
        auto provider = tls::certificate_provider<binding>::create([&] { return inputs; }, role::client).value();
        auto initial = provider.current().value();
        connection existing(initial->credentials, inbound, true);
        expect(initial->credentials.verify_peer(existing.client.handle, "service.test").value());
        expect(provider.refresh().value() == tls::refresh_status::unchanged);
        inputs.identities.clear();
        (void)inputs.identities.add(make_cert(private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value(),
            "CN=Ephemeral", enhanced_key_usage::client_auth)).value();
        auto failed_refresh = provider.refresh();
        expect(!failed_refresh && failed_refresh.error().code == errc::not_supported && provider.current().value() == initial);
        inputs.identities.clear();
        (void)inputs.identities.add(client_cert).value();
        inputs.trust = empty;
        auto update = provider.refresh_with_snapshot().value();
        expect(update.status == tls::refresh_status::replaced && update.active == provider.current().value());
        auto next = update.active;
        connection updated(next->credentials, inbound, true);
        expect(!next->credentials.verify_peer(updated.client.handle, "service.test").value());
        expect(existing.transfer_byte());
    };
}
