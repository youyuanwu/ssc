module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_enveloped(const provider_context& ctx)
{
    auto pem = read_text("certificate");
    auto other = read_text("other-certificate");
    std::array keys{read_key("key"), read_key("other-key")};
    using namespace std::string_view_literals;
    auto data = std::as_bytes(std::span("SSC\0CMS\r\nbinary\n"sv));
    certificate_collection recipients(ctx);
    for (auto text : {other, pem}) {
        (void)recipients.add(certificate_loader::load(ctx, std::as_bytes(std::span(text))).value()).value();
    }
    auto first = certificate_loader::load_pem(ctx, pem, pem_text(keys[0])).value();
    auto second = certificate_loader::load_pem(ctx, other, pem_text(keys[1])).value();
    for (std::string_view name : {"issuer", "ski", "empty", "pkcs1", "sha1"}) {
        auto envelope = read_bytes(name);
        bool legacy = name == "pkcs1" || name == "sha1";
        byte_view expected = name == "empty" ? byte_view{} : data;
        for (const auto& cert : {first, second}) {
            certificate_collection identities(ctx);
            (void)identities.add(cert).value();
            auto plain = cms::decrypt(envelope, identities);
            if (legacy) {
                if (plain || plain.error().code != errc::not_supported) throw std::runtime_error("Expected legacy CMS rejection");
            } else if (!std::ranges::equal(plain.value().bytes(), expected)) {
                throw std::runtime_error(".NET CMS content mismatch");
            }
        }
        if (legacy) continue;
        auto id = name == "ski" ? cms::recipient_identifier::subject_key_identifier : cms::recipient_identifier::issuer_and_serial_number;
        auto encoded = cms::encrypt(expected, recipients, cms::encryption_profile::rsa_oaep_sha256_aes256_cbc, id).value();
        send(name, encoded);
    }
}
