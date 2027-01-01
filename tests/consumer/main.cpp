#ifdef USE_MIXED
bool mixed_round_trip();
int main() { return mixed_round_trip() ? 0 : 1; }
#else
#ifdef USE_TLS_SCHANNEL
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#endif
#ifdef USE_TLS_OPENSSL
#include <openssl/ssl.h>
#endif
#ifdef USE_MODULES
#include <chrono>
#include <memory>
#include <system_error>
import ssc.cms;
import ssc.tls;
#ifdef USE_TLS_SCHANNEL
import ssc.tls.schannel;
#endif
#ifdef USE_TLS_OPENSSL
import ssc.tls.openssl;
#endif
#else
#include <ssc/cms.hpp>
#include <ssc/tls.hpp>
#ifdef USE_TLS_SCHANNEL
#include <ssc/tls/schannel.hpp>
#endif
#ifdef USE_TLS_OPENSSL
#include <ssc/tls/openssl.hpp>
#endif
#endif

int main()
{
#ifdef USE_TLS_OPENSSL
    auto ctx = ssc::provider_context::create(ssc::provider::openssl);
#else
    auto ctx = ssc::provider_context::create();
#endif
    if (!ctx) return 1;
    auto value = ssc::crypto::hash(*ctx, ssc::crypto::hash_algorithm::sha256, {});
    if (!value || value->value.size() != 32) return 2;
    auto cert = ssc::x509::certificate_loader::load(ssc::byte_view{});
    if (cert || cert.error().code != ssc::x509::certificate_errc::invalid_encoding) return 4;
    auto envelope = ssc::cms::decrypt({}, ssc::x509::certificate_collection(*ctx));
    if (envelope || envelope.error().code != ssc::cms::errc::invalid_envelope) return 5;
    auto signature = ssc::cms::check_signature(*ctx, {});
    if (signature || signature.error().code != ssc::cms::errc::invalid_signed_data) return 6;
    auto pfx = ssc::x509::certificate_loader::load_pkcs12(*ctx, {}, "", ssc::x509::pkcs12_loader_limits{});
    if (pfx || pfx.error().code != ssc::x509::certificate_errc::invalid_encoding) return 7;
    auto key = ssc::crypto::private_key::open_persisted(*ctx, ssc::crypto::key_storage_location::current_user, "");
    if (key || key.error().code != ssc::errc::invalid_argument) return 8;
    auto ephemeral = ssc::crypto::private_key::generate_ec(*ctx, ssc::crypto::ec_curve::nist_p256);
    if (!ephemeral) return 9;
    auto deletion = ephemeral->delete_persisted();
    if (deletion || deletion.error().code != ssc::errc::not_supported) return 10;
    auto request = ssc::x509::certificate_request::create("CN=SSC Consumer", *ephemeral,
        ssc::crypto::signature_scheme::ecdsa_p256_sha256);
    if (!request) return 11;
    auto identity = request->create_self_signed({}, std::chrono::sys_seconds{} + std::chrono::days(1));
    if (!identity) return 12;
    auto context = ssc::tls::certificate_context::create(*identity);
    if (!context || !context->target_certificate().has_private_key() ||
        !context->intermediate_certificates().empty()) return 13;
#ifdef USE_TLS_OPENSSL
    ssc::x509::certificate_collection identities(*ctx);
    if (!identities.add(*identity)) return 14;
    auto provider = ssc::tls::certificate_provider<ssc::tls::openssl::binding>::create(
        [&] { return ssc::tls::certificate_inputs{identities}; }, ssc::tls::role::client,
        [] { return std::chrono::sys_seconds{}; });
    if (!provider || provider->refresh() != ssc::tls::refresh_status::unchanged) return 14;
    auto snapshot = provider->current();
    if (!snapshot) return 14;
    auto update = provider->refresh_with_snapshot();
    if (!update || update->status != ssc::tls::refresh_status::unchanged || update->active != *snapshot) return 14;
    ssc::tls::ssl_client_authentication_options options{"service.test"};
    options.additional_target_hosts = {"renewal.test"};
    options.remote_certificate_validation_callback = [](const ssc::tls::peer_validation_context& peer) {
        return peer.errors == ssc::tls::ssl_policy_errors::none && !peer.matched_target_indices.empty();
    };
    auto pending = update->active->credentials.begin_verification(options);
    if (!pending || !pending->native_handle()) return 19;
    auto early = pending->verify_remote_certificate();
    if (early || early.error().code != ssc::errc::invalid_state) return 19;
    auto connection = SSL_new((*snapshot)->credentials.native_handle());
    if (!connection) return 15;
    SSL_free(connection);
#endif
#ifdef USE_TLS_SCHANNEL
    auto candidates = ssc::tls::certificate_selector::select<ssc::tls::schannel::binding>(
        ssc::x509::certificate_collection(*ctx), {ssc::tls::role::server});
    if (!candidates || !candidates->candidates.empty() || !candidates->errors.empty()) return 18;
    auto outbound = ssc::tls::schannel::binding::prepare_client();
    if (!outbound) return 16;
    CredHandle* credential = outbound->native_handle();
    if (!credential || !SecIsValidHandle(credential)) return 17;
    auto session = outbound->begin_verification(ssc::tls::ssl_client_authentication_options{"service.test"});
    if (!session || !session->credential_handle() || !session->native_handle() ||
        !(session->request_flags() & ISC_REQ_MANUAL_CRED_VALIDATION)) return 20;
    auto premature = session->verify_remote_certificate();
    if (premature || premature.error().code != ssc::errc::invalid_state) return 20;
#endif
    ssc::secure_buffer buffer(32);
    return ssc::random::fill(buffer.bytes()) ? 0 : 3;
}
#endif
