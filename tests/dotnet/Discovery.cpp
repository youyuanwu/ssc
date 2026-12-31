module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_discovery(const provider_context& ctx)
{
    using namespace std::chrono;
    constexpr auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
    auto key = generate_key(ctx, scheme);
    for (;;) {
        auto der = read_bytes("certificate");
        if (der.empty()) break;
        auto cert = certificate_loader::load(ctx, der).value();
        auto aia = check_error_queue(ctx, [&] { return cert.get_extension<authority_information_access>(); }).value().value();
        auto cdp = check_error_queue(ctx, [&] { return cert.get_extension<crl_distribution_points>(); }).value().value();
        send("aia", aia.raw_data);
        send("cdp", cdp.raw_data);
        auto method = read_text("method");
        auto ocsp = aia.value.enumerate_ocsp_uris();
        auto issuers = aia.value.enumerate_ca_issuers_uris();
        auto report = [](std::string_view field, const auto& uris) {
            for (const auto& uri : uris) send(field, std::as_bytes(std::span(uri)));
        };
        report("ocsp", ocsp);
        report("issuer", issuers);
        report("other", aia.value.enumerate_uris(method));
        report("crl", cdp.value.uris);
        std::cout << "end-fields" << std::endl;
        if (read_text("issue") != "yes") continue;
        auto request = certificate_request::create("CN=SSC discovery", key, scheme).value();
        request.add_extension(authority_information_access{ocsp, issuers}, aia.critical).value();
        request.add_extension(cdp.value, cdp.critical).value();
        auto issued = check_error_queue(ctx, [&] {
            return request.create_self_signed(sys_seconds{days{20000}}, sys_seconds{days{20001}});
        }).value();
        send("issued", issued.raw_data());
    }
    for (;;) {
        auto der = read_bytes("malformed");
        if (der.empty()) break;
        auto cert = certificate_loader::load(ctx, der).value();
        auto aia = check_error_queue(ctx, [&] { return cert.get_extension<authority_information_access>(); });
        auto cdp = check_error_queue(ctx, [&] { return cert.get_extension<crl_distribution_points>(); });
        if (aia || aia.error().code != certificate_errc::invalid_extension ||
            cdp || cdp.error().code != certificate_errc::invalid_extension) {
            throw std::runtime_error("Expected both discovery extensions to reject the invalid GeneralName");
        }
    }
}
