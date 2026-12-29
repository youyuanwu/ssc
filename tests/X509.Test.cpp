#ifdef SSC_BUILD_MODULES
import ssc.x509;
#else
#include <ssc/x509.hpp>
#endif

import std;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
using namespace std::string_view_literals;

static byte_view as_bytes(std::string_view text)
{
    return std::as_bytes(std::span(text));
}

static bytes changed(bytes der, std::string_view pattern, std::size_t offset, unsigned value)
{
    auto match = std::ranges::search(der, as_bytes(pattern));
    if (offset >= match.size()) throw std::logic_error("fixture pattern not found");
    match[offset] = static_cast<std::byte>(value);
    return der;
}

int main()
{
    using namespace boost::ut;
    using namespace std::chrono;

    "public_certificate_round_trip"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto der = cert.export_der();
            auto copy = [&] {
                auto input = der;
                auto loaded = certificate_loader::load(ctx, input).value();
                return certificate(loaded);
            }();
            expect(copy.selected_provider() == choice);
            expect(std::ranges::equal(copy.export_der(), der));
            expect(std::ranges::equal(copy.serial_number().value(),
                as_bytes("\xf1\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89"sv)));
            expect(copy.not_before().value() == sys_days{year{2025}/January/1});
            expect(copy.not_after().value() == sys_days{year{2051}/January/1});
            auto digest = copy.fingerprint(crypto::hash_algorithm::sha256).value();
            expect(digest.algorithm == crypto::hash_algorithm::sha256);
            expect(std::ranges::equal(digest.value, as_bytes(
                "\xb1\x8c\xb2\x10\x8d\xc0\xc2\xfb\x1f\x33\x97\xd5\x7d\xd3\xce\x36"
                "\xf2\x7e\xa5\x52\xd7\x2f\xf5\x94\x55\x1d\x76\x97\xa7\x25\x8d\xd7"sv)));
            auto pem = copy.export_pem().value();
            expect(std::ranges::equal(certificate_loader::load(ctx, as_bytes(pem)).value().export_der(), der));
            std::string crlf;
            for (auto c : pem) {
                if (c == '\n') crlf += '\r';
                crlf += c;
            }
            expect(certificate_loader::load(ctx, as_bytes(crlf)).value().export_pem().value() == pem);
        }
    };

    "expired_dotnet_certificate_loads_without_trust_or_extensions"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "dotnet.pem").value();
            expect(cert.issuer().value().rdns().at(0).at(0).text == "SSC test issuer");
            expect(cert.subject().value().rdns().at(0).at(0).text == "leaf.example.test");
            auto entries = cert.extensions().value();
            expect(entries.size() == 0);
            expect(!entries.get<basic_constraints>().value());
            auto pem = cert.export_pem().value();
            auto reloaded = certificate_loader::load(ctx, as_bytes(pem)).value();
            expect(std::ranges::equal(reloaded.export_der(), cert.export_der()));
        }
    };

    "structured_names_and_typed_extensions"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto [subject, issuer, entries] = [choice] {
                auto ctx = provider_context::create(choice).value();
                auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
                return std::tuple{cert.subject().value(), cert.issuer().value(), cert.extensions().value()};
            }();
            auto name = distinguished_name::from_der(subject.encoded()).value();
            expect(std::ranges::equal(name.encoded(), issuer.encoded()));
            const auto& rdns = subject.rdns();
            expect(rdns.size() == 4 && rdns[3].size() == 2) << fatal;
            expect(rdns[2][0].text == "One" && rdns[3][0].text == "Two");
            expect(rdns[3][1].oid == "2.5.4.3" && rdns[3][1].text == "SSC, Test");
            expect(std::ranges::equal(rdns[3][1].encoded_value, as_bytes("\x0c\x09SSC, Test"sv)));
            expect(name.rdns().at(3).at(1).text == "SSC, Test");
            auto basic = entries.get<basic_constraints>().value().value();
            expect(basic.ca && basic.path_length == 0);
            auto usage = entries.get<key_usage>().value().value();
            expect(usage.digital_signature && usage.key_cert_sign && usage.crl_sign && !usage.key_agreement);
            auto eku = entries.get<enhanced_key_usage>().value().value();
            expect(eku.purposes == std::vector<std::string>{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"});
            auto san = entries.get<subject_alternative_name>().value().value();
            expect(san.dns_names == std::vector<std::string>{"example.test"});
            expect(san.uris == std::vector<std::string>{"https://example.test"});
            expect(san.emails == std::vector<std::string>{"user@example.test"});
            expect(san.ip_addresses.size() == 2 && san.ip_addresses[0].size() == 4 &&
                san.ip_addresses[1].size() == 16);
            auto unknown = std::ranges::find(entries, "1.2.3.4", &extension::oid);
            expect(unknown != entries.end() && unknown->critical &&
                std::ranges::equal(unknown->value, as_bytes("\x04\x02\xca\xfe"sv)));
        }
    };

    "provider_name_and_pem_normalization"_test = [] {
        auto cert = certificate_loader::load_file("certificate.pem").value();
        auto der = cert.export_der();
        auto utf8 = changed(der, "SSC, Test"sv, 0, 0xc3);
        utf8 = changed(utf8, "SC, Test"sv, 0, 0xa9);
        auto pem = cert.export_pem().value();
        auto padding = pem.find("=\n-----END");
        expect(padding != std::string::npos && pem[padding - 1] == 'g') << fatal;
        pem[padding - 1] = 'h'; // Same decoded bytes, nonzero padding bits.
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto changed_cert = certificate_loader::load(ctx, utf8).value();
            auto issuer = changed_cert.issuer().value();
            const auto& attr = issuer.rdns().at(3).at(1);
            expect(attr.text == "\xc3\xa9" "C, Test");
            expect(std::ranges::equal(attr.encoded_value, as_bytes("\x0c\x09\xc3\xa9" "C, Test"sv)));
            auto malformed = certificate_loader::load(ctx, as_bytes(pem));
            expect(!malformed && malformed.error().code == errc::invalid_data);
            auto extra = der;
            extra.insert(extra.end(), der.begin(), der.end());
            auto multiple = certificate_loader::load(ctx, extra);
            expect(!multiple && multiple.error().code == errc::invalid_data);
        }
    };

    "extension_absence_malformed_value_and_duplicate_are_distinct"_test = [] {
        auto der = certificate_loader::load_file("certificate.pem").value().export_der();
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto load = [&](bytes data) { return certificate_loader::load(ctx, data).value().extensions().value(); };
            auto absent = load(changed(der, "\x06\x03\x55\x1d\x11"sv, 4, 0x70));
            expect(!absent.get<subject_alternative_name>().value());
            auto malformed = load(changed(der, "example.test"sv, 1, 0));
            auto san = malformed.get<subject_alternative_name>();
            expect(!san && san.error().code == errc::invalid_data);
            auto bad_usage = load(changed(der, "\x03\x02\x01\x86"sv, 2, 2));
            auto usage = bad_usage.get<key_usage>();
            expect(!usage && usage.error().code == errc::invalid_data);
            auto bad_flag = load(changed(der, "\x30\x06\x01\x01\xff\x02\x01\x00"sv, 4, 1));
            auto constraints = bad_flag.get<basic_constraints>();
            expect(!constraints && constraints.error().code == errc::invalid_data);
            auto duplicate = load(changed(der, "\x06\x03\x55\x1d\x25"sv, 4, 0x11));
            expect(std::ranges::count(duplicate, "2.5.29.17", &extension::oid) == 2);
            auto repeated = duplicate.get<subject_alternative_name>();
            expect(!repeated && repeated.error().code == errc::invalid_data);
        }
    };

    "strict_single_certificate_and_bounded_reads"_test = [] {
        auto cert = certificate_loader::load_file("certificate.pem").value();
        auto der = cert.export_der();
        auto pem = cert.export_pem().value();
        auto reject = [](byte_view input) {
            auto loaded = certificate_loader::load(input);
            expect(!loaded && loaded.error().code == errc::invalid_data);
        };
        reject({});
        reject(byte_view(der).first(der.size() - 1));
        reject(as_bytes(pem + pem));
        reject(as_bytes(pem + "-----BEGIN PRIVATE KEY-----\n"));
        reject(as_bytes("-----BEGIN CERTIFICATE-----\nA===\n-----END CERTIFICATE-----\n"));
        reject(as_bytes("\x30\x80\x00\x00"sv));
        reject(as_bytes("\x30\x88\xff\xff\xff\xff\xff\xff\xff\xff"sv));
        reject(changed(der, "\xa0\x03\x02\x01\x02"sv, 4, 1));
        reject(changed(der, "250101000000Z"sv, 2, '9'));
        der.push_back(std::byte{});
        reject(der);
        der.pop_back();
        auto missing = certificate_loader::load_file("missing.pem");
        expect(!missing && missing.error().code == errc::io_error);
        auto file_size = std::filesystem::file_size("certificate.pem");
        expect(certificate_loader::load_file("certificate.pem", {file_size}).has_value());
        auto too_large = certificate_loader::load_file("certificate.pem", {file_size - 1});
        expect(!too_large && too_large.error().code == errc::limit_exceeded);
        certificate_limits raised;
        ++raised.max_depth;
        auto unsafe = certificate_loader::load(der, raised);
        expect(!unsafe && unsafe.error().code == errc::invalid_argument);
        certificate_limits exact{pem.size(), der.size(), 6, 81};
        expect(certificate_loader::load(as_bytes(pem), exact).has_value());
        for (auto member : {&certificate_limits::max_input_bytes, &certificate_limits::max_der_bytes,
                &certificate_limits::max_depth, &certificate_limits::max_elements}) {
            auto lower = exact;
            --(lower.*member);
            auto loaded = certificate_loader::load(as_bytes(pem), lower);
            expect(!loaded && loaded.error().code == errc::limit_exceeded);
        }
    };
}
