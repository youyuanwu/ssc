module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_crls(const provider_context& ctx)
{
    using crl = certificate_revocation_list;
    for (;;) {
        auto input = read_bytes("crl");
        if (input.empty()) break;
        auto issuer = certificate_loader::load(ctx, read_bytes("issuer")).value();
        auto wrong = certificate_loader::load(ctx, read_bytes("wrong-issuer")).value();
        auto incompatible = certificate_loader::load(ctx, read_bytes("incompatible-issuer")).value();
        auto list = check_error_queue(ctx, [&] { return crl::load(ctx, input); }).value();
        auto verify = [&](const crl& value, const certificate& signer) {
            return check_error_queue(ctx, [&] { return value.verify_signature(signer); }).value();
        };
        if (!verify(list, issuer) || verify(list, wrong)) throw std::runtime_error("Unexpected CRL signature verdict");
        auto mismatch = check_error_queue(ctx, [&] { return list.verify_signature(incompatible); });
        if (mismatch || mismatch.error().code != crypto::key_errc::incompatible_key) {
            throw std::runtime_error("Expected incompatible key for a different CRL issuer key family");
        }
        auto changed = list.export_der();
        changed.back() ^= std::byte{1};
        auto invalid = crl::load(ctx, changed).value();
        if (verify(invalid, issuer)) throw std::runtime_error("Accepted modified CRL signature");
        auto key = issuer.public_key().value();
        if (key.algorithm() == "1.2.840.113549.1.1.1") {
            std::ranges::fill(std::span(changed).last(key.key_size().value() / 8), std::byte{0xff});
            auto outside = crl::load(ctx, changed).value();
            if (verify(outside, issuer)) throw std::runtime_error("Accepted out-of-range RSA CRL signature");
        }

        auto pem = list.export_pem().value();
        auto copy = crl::load(ctx, std::as_bytes(std::span(pem))).value();
        if (copy.export_der() != list.export_der() || !verify(copy, issuer)) throw std::runtime_error("CRL PEM mismatch");
        send("der", copy.export_der());
        send("pem", std::as_bytes(std::span(pem)));
        send("issuer-name", list.issuer_name().encoded());
        send("number", list.number().value());
        auto authority = list.authority_key_identifier().value();
        send("key-id", authority.key_identifier.value_or(bytes{}));
        send("authority-serial", authority.serial_number.value_or(bytes{}));
        std::cout << "this-update=" << list.this_update().time_since_epoch().count()
            << "\nnext-update=" << list.next_update().value().time_since_epoch().count()
            << "\ncount=" << list.entries().size() << std::endl;
        for (const auto& entry : list.entries()) {
            auto found = list.find(entry.serial_number);
            if (!found || found->revocation_time != entry.revocation_time || found->reason != entry.reason) {
                throw std::runtime_error("CRL entry lookup failed");
            }
            send("serial", entry.serial_number);
            std::cout << "revoked-at=" << entry.revocation_time.time_since_epoch().count()
                << "\nreason=" << (entry.reason ? std::to_underlying(*entry.reason) : -1) << std::endl;
        }
    }
    using namespace std::chrono;
    using namespace std::chrono_literals;
    using enum crypto::signature_scheme;
    auto at = sys_days{year{2050}/January/1} - 1s;
    for (auto scheme : {rsa_pkcs1_sha256, rsa_pss_sha256, ecdsa_p256_sha256}) {
        auto ca = issue_leaf(ctx, scheme);
        certificate_revocation_list_builder builder;
        bytes number{std::byte{}};
        if (scheme != rsa_pkcs1_sha256) {
            number.assign(16, std::byte{});
            number.front() = std::byte{0x80};
            number.back() = std::byte{17};
            builder.add_entry(ca, at, revocation_reason::key_compromise).value();
            builder.add_entry(bytes{std::byte{1}}, at - 1s).value();
            builder.add_entry(bytes{std::byte{0xff}}, at + 1s, revocation_reason::unspecified).value();
        }
        auto generated = check_error_queue(ctx, [&] { return builder.build(ca, number, at + 24h, scheme, at); }).value();
        if (!generated.verify_signature(ca).value()) throw std::runtime_error("Generated CRL signature failed");
        send("signed-crl", generated.export_der());
    }
}
