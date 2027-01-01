module ssc.tests.dotnet;
import std;
import ssc.tls;

using namespace ssc;
using namespace ssc::x509;

void check_tls(const provider_context& ctx)
{
    for (;;) {
        auto pem = read_text("leaf");
        if (pem.empty()) break;
        auto context = [&] {
            auto key = read_key("pkcs8");
            auto identity = certificate_loader::load_pem(ctx, pem, pem_text(key)).value();
            certificate_collection roots(ctx), extra(ctx);
            read_store(ctx, "root", roots);
            read_store(ctx, "extra", extra);
            auto trust = tls::certificate_trust::create_for_x509_collection(std::move(roots));
            return check_error_queue(ctx, [&] {
                return tls::certificate_context::create(identity, std::move(extra), true, std::move(trust));
            }).value();
        }();
        const auto& target = context.target_certificate();
        auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
        auto signature = target.get_private_key().value().sign(scheme, target.raw_data()).value();
        send("target", target.raw_data());
        send("signature", signature);
        auto issuers = context.intermediate_certificates();
        std::cout << "count=" << issuers.size() << std::endl;
        for (const auto& issuer : issuers) {
            if (issuer.has_private_key()) throw std::runtime_error("TLS issuer retained a private key");
            send("certificate", issuer.raw_data());
        }
    }
#ifdef TEST_OPENSSL_TLS
    if (ctx.selected_provider() == provider::openssl) {
        std::cout << "handshakes=openssl" << std::endl;
        return check_tls_handshakes(ctx);
    }
#endif
    std::cout << "handshakes=disabled" << std::endl;
}
