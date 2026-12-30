module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_signatures(const provider_context& ctx, crypto::signature_scheme scheme, std::string_view pem)
{
    auto cert = certificate_loader::load(ctx, std::as_bytes(std::span(pem))).value();
    auto signature = read_bytes("signature");
    using namespace std::string_view_literals;
    auto message = std::as_bytes(std::span("SSC\0signatures"sv));
    auto password = scheme != crypto::signature_scheme::ecdsa_p256_sha256
        ? std::as_bytes(std::span("SSC\0password"sv)) : byte_view{};
    auto key = cert.public_key().value();
    if (!key.verify(scheme, message, signature).value() || key.verify(scheme, {}, signature).value()) {
        throw std::runtime_error("Unexpected verification result for .NET signature");
    }
    auto check_import = [&](const certificate& imported) {
        if (!std::ranges::equal(imported.raw_data(), cert.raw_data())) {
            throw std::runtime_error("Unexpected PEM certificate");
        }
        auto recovered = imported.get_private_key().value();
        auto denied = recovered.export_unencrypted_pkcs8();
        if (denied || denied.error().code != crypto::key_errc::key_not_exportable ||
            !key.verify(scheme, message, recovered.sign(scheme, message).value()).value()) {
            throw std::runtime_error("Unexpected .NET key import result");
        }
    };
    auto pkcs8 = read_key("pkcs8");
    check_import(certificate_loader::load_pem(ctx, pem, pem_text(pkcs8)).value());
    check_import(certificate_loader::load_pem(ctx, pem, pem_text(read_key("legacy"))).value());
    check_import(certificate_loader::load_combined_pem(ctx, pem_text(read_key("combined"))).value());
    check_import(certificate_loader::load_encrypted_pem(ctx, pem, pem_text(read_key("encrypted")), password).value());

    auto identity = issue_leaf(ctx, scheme);
    auto mismatch = certificate_loader::load_pem(ctx, identity.export_pem().value(), pem_text(pkcs8));
    if (mismatch || mismatch.error().code != crypto::key_errc::key_mismatch) {
        throw std::runtime_error("Expected rejection of the issuer key for the subject");
    }
    auto signed_data = identity.get_private_key().value().sign(scheme, message).value();
    send("signature", signed_data);
    auto wrapped = identity.get_private_key().value().export_encrypted_pkcs8(password, 12'345).value();
    send("encrypted", wrapped.bytes());
    auto self = self_signed(identity.get_private_key().value(), scheme);
    send("self-signed", self.raw_data());
}
