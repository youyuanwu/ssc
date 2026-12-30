#ifdef SSC_BUILD_MODULES
import ssc.x509;
#else
#include <ssc/x509.hpp>
#endif

import std;

using namespace ssc;
using namespace ssc::x509;

static void text(std::string_view key, std::string_view value)
{
    std::cout << key << '=' << crypto::to_hex(std::as_bytes(std::span(value))) << '\n';
}

static void inspect(const certificate& cert)
{
    std::cout << "provider=" << (cert.selected_provider() == provider::cng ? "cng" : "openssl") << '\n';
    std::cout << "DER=" << crypto::to_hex(cert.raw_data()) << '\n';
    text("PEM", cert.export_pem().value());
    std::cout << "Version=" << cert.version() << '\n';
    std::cout << "SignatureAlgorithm=" << cert.signature_algorithm().value() << '\n';
    std::cout << "SerialNumber=" << cert.serial_number().value() << '\n';
    std::cout << "SerialNumberBytes=" << crypto::to_hex(cert.serial_number_bytes().value()) << '\n';
    std::cout << "SHA256=" << cert.fingerprint_hex(crypto::hash_algorithm::sha256).value() << '\n';
    std::cout << "NotBefore=" << cert.not_before().value().time_since_epoch().count() << '\n';
    std::cout << "NotAfter=" << cert.not_after().value().time_since_epoch().count() << '\n';
    text("Subject", cert.subject().value());
    text("Issuer", cert.issuer().value());
    text("SimpleName", cert.get_name_info(name_type::simple_name).value());
    text("DnsName", cert.get_name_info(name_type::dns_name).value());
    text("EmailName", cert.get_name_info(name_type::email_name).value());
    text("UrlName", cert.get_name_info(name_type::url_name).value());
    auto extensions = cert.extensions().value();
    for (const auto& entry : extensions) {
        std::cout << "Extension." << entry.oid << '=' << entry.critical << ':' << crypto::to_hex(entry.value) << '\n';
    }
    if (auto bc = cert.get_extension<basic_constraints>().value()) {
        std::cout << "CA=" << bc->value.certificate_authority << '\n';
        if (bc->value.path_length) std::cout << "PathLength=" << *bc->value.path_length << '\n';
    }
    if (auto ku = cert.get_extension<key_usage>().value()) {
        std::cout << "KeyUsage=" << std::to_underlying(ku->value.flags) << '\n';
    }
    if (auto eku = cert.get_extension<enhanced_key_usage>().value()) {
        std::size_t index = 0;
        for (const auto& oid : eku->value.purposes) std::cout << "EKU." << index++ << '=' << oid << '\n';
    }
    if (auto san = cert.get_extension<subject_alternative_name>().value()) {
        std::size_t dns = 0, ip = 0;
        for (const auto& name : san->value.dns_names) text("DNS." + std::to_string(dns++), name);
        for (const auto& address : san->value.ip_addresses) {
            std::cout << "IP." << ip++ << '=' << crypto::to_hex(address) << '\n';
        }
    }
    if (auto ski = cert.get_extension<subject_key_identifier>().value()) {
        std::cout << "SKI=" << crypto::to_hex(ski->value.key_identifier) << '\n';
    }
    if (auto aki = cert.get_extension<authority_key_identifier>().value()) {
        const auto& id = aki->value;
        if (id.key_identifier) std::cout << "AKI=" << crypto::to_hex(*id.key_identifier) << '\n';
        if (id.serial_number) std::cout << "AKI.Serial=" << crypto::to_hex(*id.serial_number) << '\n';
        if (id.raw_issuer) std::cout << "AKI.Issuer=" << crypto::to_hex(*id.raw_issuer) << '\n';
        if (id.named_issuer) text("AKI.Name", id.named_issuer->format());
    }
}

int main(int argc, char** argv)
{
    if (argc != 2) {
        std::cerr << "Usage: ssc_dotnet_probe <public-certificate>\n";
        return 2;
    }
    for (auto choice : {provider::cng, provider::openssl}) {
        if (!provider_context::available(choice)) continue;
        try {
            auto ctx = provider_context::create(choice).value();
            inspect(certificate_loader::load_file(ctx, argv[1]).value());
        } catch (const std::bad_expected_access<error>& failure) {
            const auto& e = failure.error();
            std::cerr << argv[1] << ": " << e.operation << " failed (SSC " << std::to_underlying(e.code)
                << ", native " << e.native_code << ")\n";
            return 1;
        }
    }
}
