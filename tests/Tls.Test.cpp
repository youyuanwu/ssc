import std;
import ssc.tls;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;

static certificate identity(const provider_context& ctx)
{
    using namespace std::chrono;
    auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
    auto request = certificate_request::create("CN=SSC TLS", key, crypto::signature_scheme::ecdsa_p256_sha256).value();
    request.add_extension(enhanced_key_usage{{enhanced_key_usage::client_auth}}, false).value();
    return request.create_self_signed(sys_days{year{2000}/January/1}, sys_days{year{2001}/January/1}).value();
}

int main()
{
    using namespace boost::ut;

    "tls_context_keeps_the_original_key_without_requiring_trust_or_a_server_purpose"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto context = [&] {
                auto cert = identity(ctx);
                auto store = certificate_store::open_memory(ctx).value();
                store.add(cert).value();
                auto trust = tls::certificate_trust::create_for_x509_store(store).value();
                store.remove(cert).value();
                return tls::certificate_context::create(cert, {}, true, trust).value();
            }();
            const auto& target = context.target_certificate();
            expect(context.intermediate_certificates().empty());
            expect(target.selected_provider() == choice && target.has_private_key());
            auto key = target.get_private_key().value();
            auto denied = key.export_unencrypted_pkcs8();
            expect(!denied && denied.error().code == crypto::key_errc::key_not_exportable);
            auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
            auto signature = key.sign(scheme, target.raw_data()).value();
            expect(target.public_key().value().verify(scheme, target.raw_data(), signature).value());
            auto public_only = certificate_loader::load(ctx, target.raw_data()).value();
            auto missing = tls::certificate_context::create(public_only);
            expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
            auto online = tls::certificate_context::create(target, {}, false);
            expect(!online && online.error().code == errc::not_supported);
        }
    };

    "tls_context_propagates_chain_limits_and_provider_mismatches"_test = [] {
        auto ctx = provider_context::create().value();
        auto target = identity(ctx);
        certificate_collection extra(ctx);
        extra.add_range(std::vector<certificate>(certificate_collection_limits{}.max_certificates, target)).value();
        certificate_collection roots(ctx);
        (void)roots.add(target).value();
        auto trust = tls::certificate_trust::create_for_x509_collection(roots);
        auto oversized = tls::certificate_context::create(target, std::move(extra), true, trust);
        expect(!oversized && oversized.error().code == errc::limit_exceeded);
        if (provider_context::available(provider::cng) && provider_context::available(provider::openssl)) {
            auto other = identity(provider_context::create(provider::openssl).value());
            auto wrong_extra = tls::certificate_context::create(other, roots);
            auto wrong_trust = tls::certificate_context::create(other, {}, true, trust);
            expect(!wrong_extra && wrong_extra.error().code == errc::provider_mismatch);
            expect(!wrong_trust && wrong_trust.error().code == errc::provider_mismatch);
        }
    };
}
