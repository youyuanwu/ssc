import ssc.x509;
import ssc.tests.identity;
import std;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
using namespace std::string_view_literals;
namespace fs = std::filesystem;

struct temporary_directory {
    fs::path path;

    temporary_directory()
    {
        std::array<std::byte, 12> id;
        ssc::random::fill(id).value();
        path = fs::temp_directory_path() / ("ssc-store-" + crypto::to_hex(id));
        if (!fs::create_directory(path)) throw std::runtime_error("Cannot create isolated directory store");
    }

    ~temporary_directory()
    {
        std::error_code ec;
        fs::remove_all(path, ec);
        boost::ut::expect(!ec);
    }
};

static void write_der(const fs::path& path, const certificate& cert)
{
    std::ofstream output(path, std::ios::binary);
    output.exceptions(std::ios::failbit | std::ios::badbit);
    auto data = cert.raw_data();
    output.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    output.close();
}

static byte_view as_bytes(std::string_view text)
{
    return std::as_bytes(std::span(text));
}

template<class T>
static T checked(result<T> value)
{
    if (!value) {
        auto& e = value.error();
        throw std::runtime_error(std::format("{}: {} ({:#x})", e.operation, e.code.message(), e.native_code));
    }
    return std::move(*value);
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
    using namespace std::chrono_literals;

    "error_domains_compose_without_numeric_collisions"_test = [] {
        std::error_code invalid = errc::invalid_argument;
        std::error_code algorithm = crypto::errc::invalid_hash_algorithm;
        std::error_code encoding = certificate_errc::invalid_encoding;
        std::error_code missing = store_errc::not_found;
        expect(invalid && algorithm && encoding && missing);
        expect(invalid != algorithm && algorithm != encoding && encoding != missing);
        expect(encoding.message() != missing.message());
        auto result = certificate_loader::load({}).and_then([](const certificate& cert) {
            return cert.fingerprint(crypto::hash_algorithm::sha256);
        });
        expect(!result && result.error().code == encoding && result.error().operation == "empty certificate");
    };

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
            expect(std::ranges::equal(copy.raw_data(), der));
            expect(copy.version() == 3 && copy.signature_algorithm().value() == "1.2.840.10045.4.3.2");
            expect(copy.serial_number().value() == "00F123456789ABCDEF0123456789");
            expect(std::ranges::equal(copy.serial_number_bytes().value(),
                as_bytes("\x00\xf1\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89"sv)));
            expect(std::ranges::equal(copy.normalized_serial_number().value(),
                as_bytes("\xf1\x23\x45\x67\x89\xab\xcd\xef\x01\x23\x45\x67\x89"sv)));
            expect(copy.not_before().value() == sys_days{year{2025}/January/1});
            expect(copy.not_after().value() == sys_days{year{2051}/January/1});
            auto digest = copy.fingerprint(crypto::hash_algorithm::sha256).value();
            expect(digest.algorithm == crypto::hash_algorithm::sha256);
            expect(std::ranges::equal(digest.value, as_bytes(
                "\xb1\x8c\xb2\x10\x8d\xc0\xc2\xfb\x1f\x33\x97\xd5\x7d\xd3\xce\x36"
                "\xf2\x7e\xa5\x52\xd7\x2f\xf5\x94\x55\x1d\x76\x97\xa7\x25\x8d\xd7"sv)));
            auto pem = copy.export_pem().value();
            expect(pem.ends_with("-----END CERTIFICATE-----"));
            expect(copy.fingerprint_hex(crypto::hash_algorithm::sha256).value() ==
                "B18CB2108DC0C2FB1F3397D57DD3CE36F27EA552D72FF594551D7697A7258DD7");
            expect(std::ranges::equal(certificate_loader::load(ctx, as_bytes(pem)).value().export_der(), der));
            std::string crlf;
            for (auto c : pem) {
                if (c == '\n') crlf += '\r';
                crlf += c;
            }
            expect(certificate_loader::load(ctx, as_bytes(crlf)).value().export_pem().value() == pem);
        }
    };

    "public_keys_retain_native_ownership_and_pin_the_complete_spki"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto check = [&](const char* path, std::string_view oid, unsigned bits, std::string_view pin) {
                auto key = certificate_loader::load_file(ctx, path).value().public_key().value();
                expect(key.selected_provider() == choice && key.algorithm() == oid);
                expect(key.key_size().value() == bits);
                auto hash = key.spki_fingerprint(crypto::hash_algorithm::sha256).value();
                expect(crypto::to_hex(hash.value) == pin);
                auto der = key.export_subject_public_key_info();
                expect(crypto::hash(ctx, hash.algorithm, der).value() == hash);
                auto pem = key.export_subject_public_key_info_pem().value();
                expect(pem.starts_with("-----BEGIN PUBLIC KEY-----\n") && pem.ends_with("\n-----END PUBLIC KEY-----"));
                auto invalid = key.spki_fingerprint(static_cast<crypto::hash_algorithm>(99));
                expect(!invalid && invalid.error().code == crypto::errc::invalid_hash_algorithm);
            };
            check("certificate.pem", "1.2.840.10045.2.1", 256,
                "DD13D034ED0DFB855E5CEED606A6CE6552E57E60606595C1B3EB1D077A9880BD");
            check("rsa.pem", "1.2.840.113549.1.1.1", 2048,
                "8ADEBAC76FA01099D91CD77CBB56485B95417437AF54B482C21C2A4BC5D279EE");
        }
    };

    "spki_identity_includes_algorithm_but_not_certificate_metadata"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto key = cert.public_key().value();
            auto load = [&](bytes der) { return certificate_loader::load(ctx, der).value().public_key().value(); };
            auto renamed = load(changed(cert.export_der(), "example.test"sv, 0, 'x'));
            auto unknown = load(changed(cert.export_der(), "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"sv, 8, 99));
            expect(unknown.algorithm() == "1.2.840.10045.2.99");
            auto size = unknown.key_size();
            expect(!size && size.error().code == errc::not_supported);
            constexpr auto sha384 = crypto::hash_algorithm::sha384;
            auto pin = key.spki_fingerprint(sha384).value();
            expect(renamed.spki_fingerprint(sha384).value() == pin);
            expect(unknown.spki_fingerprint(sha384).value() != pin);
            expect(std::ranges::equal(unknown.encoded_key_value().value(), key.encoded_key_value().value()));
            expect(crypto::to_hex(key.encoded_parameters().value().value()) == "06082A8648CE3D030107");
        }
    };

    "public_key_fields_distinguish_absent_parameters_from_der_null"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "rsa.pem").value();
            auto rsa = cert.public_key().value();
            expect(crypto::to_hex(rsa.encoded_parameters().value().value()) == "0500");
            // Extend the OID over the two NULL octets without changing the BIT STRING or outer lengths.
            auto spki = changed(rsa.export_subject_public_key_info(), "\x30\x0d\x06\x09"sv, 3, 11);
            auto absent = with_subject_spki(ctx, cert, spki).public_key().value();
            expect(!absent.encoded_parameters().value().has_value());
            auto value = absent.encoded_key_value().value();
            expect(std::ranges::equal(value, rsa.encoded_key_value().value()));
            expect(std::ranges::equal(value, std::span(spki).subspan(24)));
        }
    };

    "self_signed_requests_retain_the_signer_and_issue_fresh_v3_identities"_test = [] {
        auto start = sys_days{year{2049}/December/31} + 23h + 59min + 59s;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            for (bool rsa : {false, true}) {
                auto scheme = rsa ? crypto::signature_scheme::rsa_pss_sha256 : crypto::signature_scheme::ecdsa_p256_sha256;
                auto request = [&] {
                    auto signer = rsa ? crypto::private_key::generate_rsa(ctx, 2048).value()
                                      : crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
                    return certificate_request::create("CN=service.test, O=\"SSC, Test\", C=US", signer, scheme).value();
                }();
                auto bare = request.create_self_signed(start, start + 24h).value();
                expect(bare.has_private_key() && bare.selected_provider() == choice && !bare.source_path());
                expect(bare.version() == 3 && bare.extensions().value().size() == 0);
                expect(bare.subject().value() == "CN=service.test, O=\"SSC, Test\", C=US");
                expect(bare.issuer().value() == bare.subject().value());
                expect(bare.not_before().value() == start && bare.not_after().value() == start + 24h);
                expect(bare.signature_algorithm().value() == (rsa ? "1.2.840.113549.1.1.10" : "1.2.840.10045.4.3.2"));
                auto serial = bare.normalized_serial_number().value();
                expect(!serial.empty() && serial.size() <= 8 && serial.front() != std::byte{});
                subject_alternative_name names;
                names.dns_names = {"service.test", "*.example.test"};
                names.ip_addresses = {bytes(16)};
                names.ip_addresses.front().back() = std::byte{1};
                request.add_extension(names, false).value();
                request.add_extension(key_usage{key_usage_flags::digital_signature}, true).value();
                request.add_extension(enhanced_key_usage{{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"}}, false).value();
                request.add_extension(basic_constraints{}, true).value();
                auto identity = request.create_self_signed(start, start + 24h).value();
                expect(identity.serial_number().value() != bare.serial_number().value());
                auto key = identity.get_private_key().value();
                expect(!key.export_unencrypted_pkcs8());
                auto signature = key.sign(scheme, as_bytes("service")).value();
                for (auto target : {provider::cng, provider::openssl}) {
                    if (!provider_context::available(target)) continue;
                    auto copy = certificate_loader::load(provider_context::create(target).value(), identity.raw_data()).value();
                    expect(!copy.has_private_key() && copy.extensions().value().size() == 4);
                    expect(copy.public_key().value().verify(scheme, as_bytes("service"), signature).value());
                    auto san = copy.get_extension<subject_alternative_name>().value().value();
                    expect(!san.critical && std::ranges::equal(san.value.ip_addresses, names.ip_addresses) &&
                        std::ranges::equal(san.value.dns_names, names.dns_names));
                    auto bc = copy.get_extension<basic_constraints>().value().value();
                    expect(bc.critical && !bc.value.certificate_authority && !bc.value.path_length);
                    auto ku = copy.get_extension<key_usage>().value().value();
                    expect(ku.critical && ku.value.has(key_usage_flags::digital_signature));
                    expect(copy.get_extension<enhanced_key_usage>().value()->value.purposes.size() == 2);
                }
            }
        }
    };

    "discovery_extensions_preserve_ia5_values_and_reject_malformed_locations"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto signer = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
            auto request = certificate_request::create("CN=discovery.test", signer,
                crypto::signature_scheme::ecdsa_p256_sha256).value();
            auto at = sys_days{2025y/January/1};
            auto bare = request.create_self_signed(at, at + 24h).value();
            expect(!bare.get_extension<authority_information_access>().value());
            expect(!bare.get_extension<crl_distribution_points>().value());
            auto rejected = [&](request_extension ext, std::error_code code) {
                auto result = request.add_extension(std::move(ext), false);
                expect(!result && result.error().code == code);
            };
            rejected(authority_information_access{}, errc::invalid_argument);
            rejected(crl_distribution_points{}, errc::invalid_argument);
            rejected(authority_information_access{{}, {"\x80"}}, errc::invalid_argument);
            rejected(crl_distribution_points{{"\xc3\xa9"}}, errc::invalid_argument);
            rejected(crl_distribution_points{std::vector<std::string>(257)}, errc::limit_exceeded);
            std::vector<std::string> ocsp{"ocsp", std::string("x\0y", 3), "", "ocsp"};
            std::vector<std::string> issuers{"ldap:issuer"};
            crl_distribution_points points{{"first.crl", "", std::string("test\0", 5), "first.crl"}};
            request.add_extension(authority_information_access{ocsp, issuers}, true).value();
            request.add_extension(points, false).value();
            rejected(points, certificate_errc::duplicate_extension);
            auto cert = checked(request.create_self_signed(at, at + 24h));
            auto aia = checked(cert.get_extension<authority_information_access>()).value();
            auto cdp = checked(cert.extensions().value().get<crl_distribution_points>()).value();
            expect(aia.critical && aia.value.enumerate_ocsp_uris() == ocsp &&
                aia.value.enumerate_ca_issuers_uris() == issuers && aia.value.enumerate_uris("1.2.3").empty());
            expect(!cdp.critical && cdp.value.uris == points.uris);
            auto corrupt = [&](std::string_view pattern, std::size_t offset, unsigned replacement) {
                return checked(certificate_loader::load(ctx, changed(cert.export_der(), pattern, offset, replacement)));
            };
            for (auto bad : {corrupt("\x86\x04ocsp", 0, 0x89), corrupt("\x86\x04ocsp", 2, 0xff)}) {
                auto result = bad.get_extension<authority_information_access>();
                expect(!result && result.error().code == certificate_errc::invalid_extension);
            }
            for (auto bad : {corrupt("\x86\x09" "first.crl", 2, 0xff), corrupt("\xa0\x0b\x86\x09", 0, 0xa2)}) {
                auto result = bad.get_extension<crl_distribution_points>();
                expect(!result && result.error().code == certificate_errc::invalid_extension);
            }
            // Replace the empty URI point with a reason mask ending in a redundant zero octet.
            auto reasons = changed(cert.export_der(), "\xa0\x04\xa0\x02\x86\x00"sv, 0, 0x81);
            reasons = changed(std::move(reasons), "\x81\x04\xa0\x02\x86\x00"sv, 2, 0);
            auto invalid = checked(certificate_loader::load(ctx, reasons)).get_extension<crl_distribution_points>();
            expect(!invalid && invalid.error().code == certificate_errc::invalid_extension);
        }
    };

    "discovery_checks_general_names_without_applying_san_matching_rules"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto signer = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
            auto request = certificate_request::create("CN=locations.test", signer,
                crypto::signature_scheme::ecdsa_p256_sha256).value();
            request.add_extension(authority_information_access{{"keep", "abc"}, {}}, false).value();
            request.add_extension(crl_distribution_points{{"keep", "abc"}}, false).value();
            auto at = sys_days{2025y/January/1};
            auto original = checked(request.create_self_signed(at, at + 24h));
            auto replace_names = [&](std::string_view name) {
                auto der = original.export_der();
                for (int i = 0; i < 2; ++i) {
                    auto match = std::ranges::search(der, as_bytes("\x86\x03" "abc"));
                    if (match.size() != name.size()) throw std::logic_error("missing discovery location");
                    std::ranges::copy(as_bytes(name), match.begin());
                }
                return checked(certificate_loader::load(ctx, der));
            };
            for (auto name : {"\x87\x03" "abc"sv, "\xa4\x03\x02\x01\x01"sv, "\x83\x03" "abc"sv}) {
                auto cert = replace_names(name);
                auto aia = cert.get_extension<authority_information_access>();
                auto cdp = cert.get_extension<crl_distribution_points>();
                const std::vector<std::string> expected{"keep"};
                expect(aia && *aia && (**aia).value.enumerate_ocsp_uris() == expected);
                expect(cdp && *cdp && (**cdp).value.uris == expected);
            }
            for (auto name : {"\xa6\x03\x16\x01x"sv, "\x88\x03\x2a\x80\x00"sv, "\xa5\x03\x02\x01\x00"sv}) {
                auto cert = replace_names(name);
                auto aia = cert.get_extension<authority_information_access>();
                auto cdp = cert.get_extension<crl_distribution_points>();
                expect(!aia && aia.error().code == certificate_errc::invalid_extension);
                expect(!cdp && cdp.error().code == certificate_errc::invalid_extension);
            }
        }
    };

    "hostname_matching_uses_only_the_requested_san_type_before_literal_cn"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto key = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256));
            auto request = checked(certificate_request::create("CN=127.0.0.1", key,
                crypto::signature_scheme::ecdsa_p256_sha256));
            auto start = sys_days{year{2025}/January/1};
            auto bare = checked(request.create_self_signed(start, start + 24h));
            expect(checked(bare.matches_hostname("127.0.0.1")));
            expect(!checked(bare.matches_hostname("127.0.0.1", true, false)));
            expect(!checked(bare.matches_hostname("127.1")));
            subject_alternative_name names;
            names.dns_names = {"api.test", "*.svc.test", "192.0.2.1"};
            names.ip_addresses = {bytes(16)};
            names.ip_addresses.front().back() = std::byte{1};
            request.add_extension(names, false).value();
            auto cert = checked(request.create_self_signed(start, start + 24h));
            expect(checked(cert.matches_hostname("API.TEST.")));
            expect(checked(cert.matches_hostname("node.SVC.test")));
            expect(!checked(cert.matches_hostname("node.svc.test", false)));
            expect(!checked(cert.matches_hostname("a.b.svc.test")));
            expect(!checked(cert.matches_hostname("svc.test")));
            expect(!checked(cert.matches_hostname("192.0.2.1")));
            expect(!checked(cert.matches_hostname("127.0.0.1")));
            expect(checked(cert.matches_hostname("[0:0:0:0:0:0:0:1]")));
            expect(!checked(cert.matches_hostname("::1%3")));
            for (auto invalid : {""sv, "api.test\0.bad"sv, "::1\0.bad"sv, "*.svc.test"sv, "a..test"sv,
                    "https://api.test"sv, "api.test:443"sv, "a:::b"sv, "b\xc3\xbc" "cher.test"sv}) {
                auto match = cert.matches_hostname(invalid);
                expect(!match && match.error().code == errc::invalid_argument);
            }
        }
    };

    "crl_builder_keeps_signed_snapshots_and_removes_only_the_last_duplicate"_test = [] {
        auto at = sys_days{year{2025}/January/1};
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto signer = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256));
            auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
            auto request = checked(certificate_request::create("CN=SSC CRL root", signer, scheme));
            request.add_extension(basic_constraints{true, {}}, true).value();
            request.add_extension(key_usage{key_usage_flags::key_cert_sign | key_usage_flags::crl_sign}, true).value();
            auto ca = checked(request.create_self_signed(at - 24h, at + 48h));
            auto serial = checked(ca.serial_number_bytes());
            certificate_revocation_list_builder builder;
            expect(!builder.build(ca, -1, at + 24h, scheme, at));
            expect(!builder.build(ca, 1, at, scheme, at));
            expect(!builder.build(ca, byte_view{}, at + 24h, scheme, at));
            expect(!builder.build(ca, as_bytes("\x00\x01"sv), at + 24h, scheme, at));
            auto mismatch = builder.build(ca, 1, at + 24h, crypto::signature_scheme::rsa_pss_sha256, at);
            expect(!mismatch && mismatch.error().code == crypto::key_errc::incompatible_key);
            auto empty = checked(builder.build(ca, 0, at + 24h, scheme, at));
            expect(empty.entries().empty() && empty.number() == bytes{std::byte{}});
            expect(!builder.remove_entry(serial));
            builder.add_entry(ca, at - 1s, revocation_reason::key_compromise).value();
            builder.add_entry(serial, at, revocation_reason::certificate_hold).value();
            auto two = checked(builder.build(ca, 128, at + 24h, scheme, at));
            expect(two.entries().size() == 2 && two.find(serial)->reason == revocation_reason::certificate_hold);
            expect(builder.remove_entry(serial));
            auto one = checked(builder.build(ca, 129, at + 24h, scheme, at));
            expect(one.entries().size() == 1 && one.entries().front().reason == revocation_reason::key_compromise);
            expect(two.entries().size() == 2 && empty.entries().empty());
            for (auto target : {provider::cng, provider::openssl}) {
                if (!provider_context::available(target)) continue;
                auto other = checked(provider_context::create(target));
                auto root = checked(certificate_loader::load(other, ca.raw_data()));
                auto list = checked(certificate_revocation_list::load(other, one.export_der()));
                expect(checked(list.verify_signature(root)));
                chain_policy policy(other);
                policy.trust_mode = chain_trust_mode::custom_root_trust;
                checked(policy.custom_trust_store.add(root));
                policy.verification_time = at;
                policy.revocation_mode = revocation_mode::offline;
                policy.revocation_flag = revocation_flag::entire_chain;
                policy.crls = {list};
                auto path = checked(chain::build(root, policy));
                expect(!path.trusted && path.status == chain_status_flags::revoked);
            }
        }
    };

    "crl_builder_moves_transfer_the_serial_byte_budget_with_the_entries"_test = [] {
        certificate_revocation_list_builder source;
        const bytes serial(8192, std::byte{1});
        for (std::size_t i = 0; i < crl_limits{}.max_der_bytes / serial.size(); ++i) {
            source.add_entry(serial).value();
        }
        auto small = as_bytes("\x01"sv);
        auto moved = std::move(source);
        expect(source.add_entry(small).has_value());
        auto full = moved.add_entry(small);
        expect(!full && full.error().code == errc::limit_exceeded);

        source = std::move(moved);
        expect(moved.add_entry(small).has_value());
        expect(!source.remove_entry(small));
        expect(source.remove_entry(serial));
        expect(source.add_entry(serial).has_value());
    };

    "crl_builder_rejects_invalid_entries_and_unauthorized_issuers"_test = [] {
        auto at = sys_days{year{2025}/January/1};
        certificate_revocation_list_builder builder;
        for (auto serial : {""sv, "\x00\x01"sv, "\xff\x80"sv}) {
            auto invalid = builder.add_entry(as_bytes(serial), at);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        for (auto reason : {revocation_reason::remove_from_crl, revocation_reason::aa_compromise,
            static_cast<revocation_reason>(7), static_cast<revocation_reason>(12)}) {
            auto invalid = builder.add_entry(as_bytes("\x01"sv), at, reason);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        expect(!builder.add_entry(as_bytes("\x01"sv), sys_seconds::max()));
        auto scheme = crypto::signature_scheme::rsa_pkcs1_sha256;
        auto key = checked(crypto::private_key::generate_rsa(2048));
        auto request = checked(certificate_request::create("CN=Not authorized", key, scheme));
        auto bare = checked(request.create_self_signed(at, at + 24h));
        auto invalid = builder.build(bare, 1, at + 24h, scheme, at);
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        request.add_extension(basic_constraints{true, {}}, true).value();
        request.add_extension(key_usage{key_usage_flags::key_cert_sign}, true).value();
        auto ca = checked(request.create_self_signed(at, at + 24h));
        auto denied = builder.build(ca, 1, at + 24h, scheme, at);
        expect(!denied && denied.error().code == errc::invalid_argument);
        auto public_only = checked(certificate_loader::load(ca.raw_data()));
        auto missing = builder.build(public_only, 1, at + 24h, scheme, at);
        expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
    };

    "crl_inspection_preserves_v1_entries_without_assuming_trust_or_freshness"_test = [] {
        using crl = certificate_revocation_list;
        // A v1 list with no nextUpdate or extensions and a deliberately invalid signature.
        constexpr auto encoded =
            "\x30\x59\x30\x44"
            "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
            "\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03" "CRL"
            "\x17\x0d" "250101000000Z"
            "\x30\x14\x30\x12\x02\x01\x01\x17\x0d" "241231235959Z"
            "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
            "\x03\x02\x00\x01"sv;
        auto input = as_bytes(encoded);
        auto issued = sys_days{year{2025}/January/1};
        temporary_directory directory;
        auto path = directory.path / "issuer.crl";
        std::ofstream(path, std::ios::binary).write(encoded.data(), encoded.size());
        auto der = checked(crl::load_file(path)).export_der();
        expect(std::ranges::equal(der, input));
        auto pem = checked(checked(crl::load(der)).export_pem());
        auto pem_path = directory.path / "issuer.pem";
        std::ofstream(pem_path, std::ios::binary) << pem;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto list = checked(crl::load_file(ctx, pem_path));
            expect(list.selected_provider() == choice && list.export_der() == der);
            expect(list.issuer() == "CN=CRL" && !list.number() && !list.authority_key_identifier());
            expect(list.this_update() == issued && !list.next_update() && list.entries().size() == 1);
            auto entry = list.find(as_bytes("\x01"sv));
            expect(entry && !entry->reason && entry->revocation_time == issued - 1s);
            expect(!list.find(as_bytes("\x00\x01"sv)) && !list.find(as_bytes("\x02"sv)));
            auto other = choice == provider::cng ? provider::openssl : provider::cng;
            chain_policy policy(ctx);
            policy.revocation_mode = revocation_mode::offline;
            policy.crls = {list};
            if (provider_context::available(other)) {
                auto issuer = checked(certificate_loader::load_file(checked(provider_context::create(other)), "rsa.pem"));
                auto status = list.verify_signature(issuer);
                expect(!status && status.error().code == errc::provider_mismatch);
                auto mismatch = chain::build(issuer, policy);
                expect(!mismatch && mismatch.error().code == errc::provider_mismatch);
            }
            auto cert = checked(certificate_loader::load_file(ctx, "rsa.pem"));
            policy.crls.assign(129, list);
            auto excessive = chain::build(cert, policy);
            expect(!excessive && excessive.error().code == errc::limit_exceeded);
            policy.crls.clear();
            policy.crls.push_back(std::move(list));
            policy.crls.push_back(list);
            auto empty = chain::build(cert, policy);
            expect(!empty && empty.error().code == errc::invalid_state);
            auto limited = crl::load(ctx, input, {.max_entries = 0});
            expect(!limited && limited.error().code == errc::limit_exceeded);
            auto file_limit = crl::load_file(ctx, path, {.max_input_bytes = input.size() - 1});
            expect(!file_limit && file_limit.error().code == errc::limit_exceeded);
            auto der_limit = crl::load(ctx, as_bytes(pem), {.max_der_bytes = input.size() - 1});
            expect(!der_limit && der_limit.error().code == errc::limit_exceeded);
            auto invalid = crl::load(ctx, input, {.max_entries = crl_limits{}.max_entries + 1});
            expect(!invalid && invalid.error().code == errc::invalid_argument);
            auto trailing = der;
            trailing.push_back(std::byte{});
            expect(!crl::load(ctx, trailing) && !crl::load(ctx, as_bytes(pem + "\n" + pem)));
            expect(!crl::load(ctx, input.first(input.size() - 1)));
            auto different_algorithm = changed(der, "\x0b\x05\x00"sv, 0, 0x0c);
            expect(!crl::load(ctx, different_algorithm));
        }
    };

    "crl_loading_rejects_unsupported_scope_and_invalid_numbers"_test = [] {
        // v2 with CRL number 1. Loading checks extensions independently of the signature.
        auto input = as_bytes(
            "\x30\x56\x30\x41\x02\x01\x01"
            "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
            "\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03" "CRL"
            "\x17\x0d" "250101000000Z"
            "\xa0\x0e\x30\x0c\x30\x0a\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x01"
            "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"
            "\x03\x02\x00\x01"sv);
        auto der = bytes(input.begin(), input.end());
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto load = [&](byte_view data) { return certificate_revocation_list::load(ctx, data); };
            auto list = checked(load(der));
            expect(std::ranges::equal(list.number().value(), as_bytes("\x01"sv)) && list.entries().empty());
            constexpr auto number = "\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x01"sv;
            auto delta = load(changed(der, number, 4, 0x1b));
            expect(!delta && delta.error().code == errc::not_supported);
            auto negative = load(changed(der, number, 9, 0xff));
            expect(!negative && negative.error().code == certificate_errc::invalid_extension);
            auto partial_oid = load(changed(der, number, 4, 0x81));
            expect(!partial_oid && partial_oid.error().code == certificate_errc::invalid_encoding);
            auto version = load(changed(der, "\x02\x01\x01"sv, 2, 0));
            expect(!version && version.error().code == certificate_errc::invalid_encoding);
        }
    };

    "crl_preflight_keeps_extension_diagnostics_and_explicit_epoch_dates"_test = [] {
        constexpr auto algorithm = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00"sv;
        constexpr auto name = "\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x0c\x03" "CRL"sv;
        constexpr auto epoch = "\x18\x0f" "16010101000000Z"sv;
        constexpr auto early = "\x18\x0f" "16001231235959Z"sv;
        constexpr auto invalid = "\x18\x0f" "15000229000000Z"sv;
        auto make_list = [&](std::string_view updated, std::string_view fields) {
            auto tbs = std::string("\x02\x01\x01"sv).append(algorithm).append(name).append(updated).append(fields);
            auto outer = std::string{'\x30', static_cast<char>(tbs.size())}.append(tbs).append(algorithm)
                .append("\x03\x02\x00\x01"sv);
            auto encoded = std::string{'\x30', static_cast<char>(outer.size())}.append(outer);
            auto data = as_bytes(encoded);
            return bytes(data.begin(), data.end());
        };
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto load = [&](std::string_view updated, std::string_view fields) {
                return certificate_revocation_list::load(ctx, make_list(updated, fields));
            };
            auto duplicate = load(epoch, "\xa0\x1a\x30\x18"
                "\x30\x0a\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x01"
                "\x30\x0a\x06\x03\x55\x1d\x14\x04\x03\x02\x01\x02"sv);
            expect(!duplicate && duplicate.error().code == certificate_errc::duplicate_extension);
            auto indirect = load("\x17\x0d" "250101000000Z"sv, std::string("\x30\x36\x30\x34\x02\x01\x01\x17\x0d" "250101000000Z"
                "\x30\x20\x30\x1e\x06\x03\x55\x1d\x1d\x01\x01\xff\x04\x14\x30\x12\xa4\x10"sv).append(name));
            expect(!indirect && indirect.error().code == errc::not_supported);
            auto list = checked(load(epoch, epoch));
            expect(list.next_update() && *list.next_update() == sys_days{year{1601}/January/1});
            auto bad_date = load(invalid, epoch);
            expect(!bad_date && bad_date.error().code == certificate_errc::invalid_encoding);
            auto before = load(early, epoch);
            auto next = load(epoch, early);
            auto entry = load(epoch, "\x30\x16\x30\x14\x02\x01\x01\x18\x0f" "16001231235959Z"sv);
            if (choice == provider::cng) {
                expect(!before && before.error().code == errc::not_supported);
                expect(!next && next.error().code == errc::not_supported);
                expect(!entry && entry.error().code == errc::not_supported);
            } else {
                auto expected = sys_days{year{1601}/January/1} - 1s;
                expect(before && before->this_update() == expected);
                expect(next && next->next_update() == expected);
                expect(entry && entry->entries().front().revocation_time == expected);
            }
        }
    };

    "chains_keep_extra_certificates_untrusted_and_return_public_certificates"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto path = [&] {
                auto signer = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256));
                auto request = checked(certificate_request::create("CN=SSC Chain", signer,
                    crypto::signature_scheme::ecdsa_p256_sha256));
                auto start = sys_days{year{2025}/January/1};
                auto leaf = checked(request.create_self_signed(start, start + 24h));
                chain_policy policy(ctx);
                policy.verification_time = start + 12h;
                checked(policy.extra_store.add(leaf));
                auto system = checked(chain::build(leaf, policy));
                expect(!system.trusted && system.status == chain_status_flags::untrusted_root);
                policy.trust_mode = chain_trust_mode::custom_root_trust;
                auto denied = checked(chain::build(leaf, policy));
                expect(!denied.trusted && denied.status == chain_status_flags::untrusted_root);
                expect(denied.native_status != 0);
                checked(policy.custom_trust_store.add(leaf));
                policy.verification_time = start + 24h;
                auto boundary = checked(chain::build(leaf, policy));
#ifdef TEST_OPENSSL_3
                if (choice == provider::openssl) {
                    expect(!boundary.trusted && boundary.status == chain_status_flags::not_time_valid);
                } else
#endif
                {
                    expect(boundary.trusted && boundary.status == chain_status_flags::none);
                }
                for (auto time : {start - 1s, start + 24h + 1s}) {
                    policy.verification_time = time;
                    auto rejected = checked(chain::build(leaf, policy));
                    expect(!rejected.trusted && rejected.status == chain_status_flags::not_time_valid);
                    expect(rejected.elements.at(0).status == rejected.status);
                    expect(rejected.elements.at(0).native_status != 0);
                }
                policy.verification_time = sys_seconds::max();
                auto invalid = chain::build(leaf, policy);
                expect(!invalid && invalid.error().code == errc::invalid_argument);
                policy.verification_time = start + 12h;
                return checked(chain::build(leaf, policy));
            }();
            expect(path.trusted && path.status == chain_status_flags::none && path.native_status == 0);
            expect(path.elements.size() == 1);
            const auto& cert = path.elements.at(0).cert;
            expect(!cert.has_private_key() && cert.subject().value() == "CN=SSC Chain");
        }
    };

    "chain_application_policy_checks_all_purposes_and_keeps_time_errors"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto signer = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256));
            auto request = checked(certificate_request::create("CN=SSC EKU", signer,
                crypto::signature_scheme::ecdsa_p256_sha256));
            request.add_extension(enhanced_key_usage{{enhanced_key_usage::server_auth, "1.2.3.4"}}, true).value();
            auto start = sys_days{year{2025}/January/1};
            auto cert = checked(request.create_self_signed(start, start + 24h));
            chain_policy policy(ctx);
            policy.trust_mode = chain_trust_mode::custom_root_trust;
            checked(policy.custom_trust_store.add(cert));
            policy.verification_time = start + 12h;
            policy.application_policy = {"1.2.3.4", enhanced_key_usage::server_auth};
            expect(checked(chain::build(cert, policy)).trusted);
            policy.application_policy.push_back(enhanced_key_usage::client_auth);
            auto denied = checked(chain::build(cert, policy));
            expect(!denied.trusted && denied.status == chain_status_flags::not_valid_for_usage);
            expect(denied.elements.at(0).status == denied.status);
            policy.verification_time = start + 25h;
            auto expired = checked(chain::build(cert, policy));
            expect(!expired.trusted && expired.status ==
                (chain_status_flags::not_valid_for_usage | chain_status_flags::not_time_valid));
            policy.verification_time = start + 12h;
            policy.application_policy.clear();
            expect(checked(chain::build(cert, policy)).trusted);
        }
    };

    "chain_revocation_does_not_treat_a_partial_path_as_a_trusted_root"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto cert = checked(certificate_loader::load_file(ctx, "dotnet.pem"));
            chain_policy policy(ctx);
            policy.trust_mode = chain_trust_mode::custom_root_trust;
            policy.revocation_mode = static_cast<revocation_mode>(1);
            auto mode = chain::build(cert, policy);
            expect(!mode && mode.error().code == errc::invalid_argument);
            policy.revocation_mode = revocation_mode::offline;
            policy.revocation_flag = static_cast<revocation_flag>(-1);
            auto scope = chain::build(cert, policy);
            expect(!scope && scope.error().code == errc::invalid_argument);
            policy.revocation_flag = revocation_flag::exclude_root;
            auto path = checked(chain::build(cert, policy));
            using enum chain_status_flags;
            auto expected = partial_chain | revocation_status_unknown | offline_revocation;
            expect(!path.trusted && (path.status & expected) == expected);
            expect((path.elements.at(0).status & offline_revocation) != none);
            expect(path.elements.at(0).revocation.failure == revocation_failure::missing_issuer);
        }
    };

    "chain_rejects_invalid_application_policy_before_native_evaluation"_test = [] {
        auto cert = checked(certificate_loader::load_file("authority.pem"));
        chain_policy policy;
        for (auto id : {""sv, "serverAuth"sv, "1.40.1"sv, "1.2.03"sv, "1.2.3\0.4"sv}) {
            policy.application_policy = {std::string(id)};
            auto invalid = chain::build(cert, policy);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        policy.application_policy.assign(129, enhanced_key_usage::server_auth);
        auto excessive = chain::build(cert, policy);
        expect(!excessive && excessive.error().code == errc::limit_exceeded);
    };

    "chains_report_unsupported_critical_extensions_on_the_certificate"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            auto cert = checked(certificate_loader::load_file(ctx, "certificate.pem"));
            chain_policy policy(ctx);
            policy.trust_mode = chain_trust_mode::custom_root_trust;
            policy.verification_time = sys_days{year{2026}/January/1};
            checked(policy.custom_trust_store.add(cert));
            auto path = checked(chain::build(cert, policy));
            auto expected = chain_status_flags::has_not_supported_critical_extension;
            if (choice == provider::cng) expected = expected | chain_status_flags::invalid_extension;
            expect(!path.trusted && path.status == expected);
            expect(path.elements.at(0).status == expected);
        }
    };

    "chain_policy_rejects_invalid_and_mixed_trust_modes"_test = [] {
        auto cert = checked(certificate_loader::load_file("authority.pem"));
        chain_policy policy;
        checked(policy.custom_trust_store.add(cert));
        auto mixed = chain::build(cert, policy);
        expect(!mixed && mixed.error().code == errc::invalid_argument);
        policy.custom_trust_store.clear();
        policy.trust_mode = static_cast<chain_trust_mode>(-1);
        auto invalid = chain::build(cert, policy);
        expect(!invalid && invalid.error().code == errc::invalid_argument);
    };

    "chain_policy_rejects_foreign_providers_and_excess_certificates"_test = [] {
        auto cert = checked(certificate_loader::load_file("authority.pem"));
        chain_policy policy;
        policy.trust_mode = chain_trust_mode::custom_root_trust;
        checked(policy.custom_trust_store.add(cert));
        auto other = cert.selected_provider() == provider::cng ? provider::openssl : provider::cng;
        if (provider_context::available(other)) {
            auto ctx = checked(provider_context::create(other));
            auto foreign = checked(certificate_loader::load(ctx, cert.raw_data()));
            auto mismatch = chain::build(foreign, policy);
            expect(!mismatch && mismatch.error().code == errc::provider_mismatch);
        }
        for (std::size_t i = 0; i < certificate_collection_limits{}.max_certificates; ++i) {
            checked(policy.extra_store.add(cert));
        }
        auto excessive = chain::build(cert, policy);
        expect(!excessive && excessive.error().code == errc::limit_exceeded);
    };

    "self_signed_root_requires_explicit_ca_and_signing_usage"_test = [] {
        using enum key_usage_flags;
        auto start = sys_days{year{2025}/January/1};
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
                crypto::key_export_policy::exportable).value();
            auto name = certificate_loader::load_file(ctx, "certificate.pem").value().subject_name().value();
            auto request = certificate_request::create(name, key, crypto::signature_scheme::ecdsa_p256_sha256).value();
            auto first = sys_days{year{1950}/January/1};
            auto last = sys_days{year{10000}/January/1} - 1s;
            auto boundary = request.create_self_signed(first, last).value();
            expect(boundary.not_before().value() == first && boundary.not_after().value() == last);
            chain_policy policy(ctx);
            policy.trust_mode = chain_trust_mode::custom_root_trust;
            checked(policy.custom_trust_store.add(boundary));
            for (auto time : {first + 1s, last - 1s}) {
                policy.verification_time = time;
                auto path = chain::build(boundary, policy);
                if (choice == provider::openssl && !path) {
                    expect(path.error().code == errc::not_supported && path.error().source == error_source::openssl);
                } else {
                    expect(checked(std::move(path)).trusted);
                }
            }
            expect(!request.create_self_signed(first - 1s, last));
            expect(!certificate_request::create("CN=" + std::string(65, 'a'), key,
                crypto::signature_scheme::ecdsa_p256_sha256));
            expect(!request.add_extension(basic_constraints{false, 1}, true));
            request.add_extension(basic_constraints{true, 0}, true).value();
            expect(!request.create_self_signed(start, start + 24h));
            request.add_extension(key_usage{key_cert_sign | crl_sign}, true).value();
            auto duplicate = request.add_extension(key_usage{digital_signature}, false);
            expect(!duplicate && duplicate.error().code == certificate_errc::duplicate_extension);
            auto id = key.public_key().value().spki_fingerprint(crypto::hash_algorithm::sha256).value();
            request.add_extension(subject_key_identifier{id.value}, false).value();
            auto root = request.create_self_signed(start, start + 24h).value();
            auto bc = root.get_extension<basic_constraints>().value().value();
            expect(bc.critical && bc.value.certificate_authority && bc.value.path_length == 0);
            expect(root.get_extension<key_usage>().value()->value.has(key_cert_sign | crl_sign));
            expect(std::ranges::equal(root.get_extension<subject_key_identifier>().value()->value.key_identifier, id.value));
            expect(std::ranges::equal(root.subject_name().value().encoded(), name.encoded()));
            expect(root.get_private_key().value().export_unencrypted_pkcs8().has_value());
        }
    };

    "certificate_request_rejects_invalid_names_schemes_dates_and_extensions"_test = [] {
        auto key = crypto::private_key::generate_ec(crypto::ec_curve::nist_p256).value();
        constexpr auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
        for (auto name : {""sv, "missing"sv, "CN="sv, "CN=\"a"sv, "CN=a\0b"sv, "CN=a,"sv, "C=USA"sv}) {
            expect(!certificate_request::create(name, key, scheme));
        }
        auto wrong = certificate_request::create("CN=test", key, crypto::signature_scheme::rsa_pss_sha256);
        expect(!wrong && wrong.error().code == crypto::key_errc::incompatible_key);
        auto request = certificate_request::create("CN=test", key, scheme).value();
        auto start = sys_days{year{2025}/January/1};
        expect(!request.create_self_signed(start, start - 1s));
        expect(!request.create_self_signed(start, sys_seconds::max()));
        expect(!request.add_extension(subject_alternative_name{}, false));
        subject_alternative_name names;
        names.dns_names = {"bad..test"};
        expect(!request.add_extension(names, false));
        names.dns_names.clear();
        names.ip_addresses = {bytes(5)};
        expect(!request.add_extension(names, false));
        expect(!request.add_extension(enhanced_key_usage{{"1.2.03"}}, false));
        expect(!request.add_extension(key_usage{key_usage_flags::encipher_only}, true));
        expect(!request.add_extension(key_usage{key_usage_flags::key_agreement}, true));
        request.add_extension(key_usage{key_usage_flags::key_cert_sign}, true).value();
        expect(!request.create_self_signed(start, start + 24h));
    };

    "private_key_associations_survive_snapshots_but_not_public_export"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            for (bool rsa : {false, true}) {
                auto fixture = certificate_loader::load_file(ctx, rsa ? "rsa.pem" : "certificate.pem").value();
                auto identity = [&] {
                    auto signer = rsa ? crypto::private_key::generate_rsa(ctx, 2048).value()
                                      : crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
                    auto mismatch = fixture.copy_with_private_key(signer);
                    expect(!mismatch && mismatch.error().code == crypto::key_errc::key_mismatch);
                    auto plain = with_subject_key(ctx, fixture, signer);
                    auto attached = plain.copy_with_private_key(signer).value();
                    expect(!plain.has_private_key() && attached.has_private_key());
                    auto missing = plain.get_private_key();
                    expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
                    expect(std::ranges::equal(plain.raw_data(), attached.raw_data()));
                    auto again = attached.copy_with_private_key(signer);
                    expect(!again && again.error().code == crypto::key_errc::key_already_present);

                    auto store = certificate_store::open_memory(ctx).value();
                    store.add(fixture).value();
                    store.add(attached).value();
                    auto duplicate = store.add(plain);
                    expect(!duplicate && duplicate.error().code == store_errc::already_exists);
                    store.remove(fixture).value();
                    auto snapshot = store.certificates().value();
                    store.remove(plain).value();
                    store.add(plain).value();
                    auto refreshed = store.certificates().value();
                    expect(!refreshed.at(0).has_private_key());
                    return snapshot.at(0);
                }();
                expect(identity.has_private_key());
                auto plain = certificate_loader::load(ctx, identity.raw_data()).value();
                expect(!plain.has_private_key());
                auto signer = identity.get_private_key().value();
                identity = plain;
                auto scheme = rsa ? crypto::signature_scheme::rsa_pss_sha256 : crypto::signature_scheme::ecdsa_p256_sha256;
                auto signature = signer.sign(scheme, as_bytes("after release")).value();
                expect(plain.public_key().value().verify(scheme, as_bytes("after release"), signature).value());
            }
        }
    };

    "association_checks_algorithm_ec_usage_and_provider"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
            auto rsa = certificate_loader::load_file(ctx, "rsa.pem").value();
            auto wrong = rsa.copy_with_private_key(key);
            expect(!wrong && wrong.error().code == crypto::key_errc::incompatible_key);
            auto cert = with_subject_key(ctx, certificate_loader::load_file(ctx, "certificate.pem").value(), key);
            auto usage = [&](unsigned flags) {
                auto der = changed(cert.export_der(), "\x03\x02\x01\x86"sv, 2, 3);
                der = changed(std::move(der), "\x03\x02\x03\x86"sv, 3, flags);
                return certificate_loader::load(ctx, der).value().copy_with_private_key(key);
            };

            auto agreement = usage(0x08);
            expect(!agreement && agreement.error().code == crypto::key_errc::incompatible_key);
            expect(usage(0x88).has_value());
            auto other = choice == provider::cng ? provider::openssl : provider::cng;
            if (provider_context::available(other)) {
                auto different = certificate_loader::load(provider_context::create(other).value(), cert.raw_data()).value();
                auto mismatch = different.copy_with_private_key(key);
                expect(!mismatch && mismatch.error().code == errc::provider_mismatch);
            }
            auto moved = std::move(key);
            auto invalid = cert.copy_with_private_key(key);
            expect(!invalid && invalid.error().code == errc::invalid_state);
        }
    };

    "certificate_key_references_preserve_export_policy"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
                crypto::key_export_policy::exportable).value();
            auto plain = with_subject_key(ctx, certificate_loader::load_file(ctx, "dotnet.pem").value(), key);
            auto store = certificate_store::open_memory(ctx).value();
            store.add(plain.copy_with_private_key(key).value()).value();
            auto snapshot = store.certificates().value();
            auto der = snapshot.at(0).get_private_key().value().export_unencrypted_pkcs8().value();
            auto imported = crypto::private_key::import_unencrypted_der(ctx,
                crypto::private_key_format::pkcs8, der.bytes()).value();
            auto attached = plain.copy_with_private_key(imported).value();
            auto denied = attached.get_private_key().value().export_unencrypted_pkcs8();
            expect(!denied && denied.error().code == crypto::key_errc::key_not_exportable);
        }
    };

    "combined_pem_requires_one_certificate_and_one_matching_key_in_either_order"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto signer = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
                crypto::key_export_policy::exportable).value();
            auto fixture = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto cert = with_subject_key(ctx, fixture, signer);
            auto public_pem = cert.export_pem().value();
            auto private_pem = signer.export_unencrypted_pkcs8_pem().value();
            std::string_view key(reinterpret_cast<const char*>(private_pem.bytes().data()), private_pem.bytes().size());
            auto load = [&](std::initializer_list<std::string_view> parts, certificate_limits limits = {}) {
                std::size_t size = 0;
                for (auto part : parts) size += part.size();
                secure_buffer input(size);
                auto dest = input.bytes().begin();
                for (auto part : parts) dest = std::ranges::copy(as_bytes(part), dest).out;
                return certificate_loader::load_combined_pem(ctx,
                    {reinterpret_cast<const char*>(input.bytes().data()), size}, limits);
            };
            certificate_limits limits;
            limits.max_input_bytes = public_pem.size() + 1 + key.size();
            auto identity = load({public_pem, "\n", key}, limits).value();
            expect(identity.has_private_key() && identity.selected_provider() == choice);
            expect(std::ranges::equal(identity.raw_data(), cert.raw_data()));
            auto exported = identity.get_private_key().value().export_unencrypted_pkcs8_pem();
            expect(!exported && exported.error().code == crypto::key_errc::key_not_exportable);
            expect(load({key, "\r\n\r\n", public_pem, "\r\n"}).value().has_private_key());
            --limits.max_input_bytes;
            auto large = load({public_pem, "\n", key}, limits);
            expect(!large && large.error().code == errc::limit_exceeded);
            expect(!load({public_pem}));
            expect(!load({key, "\n", key}));
            expect(!load({public_pem, "\n", public_pem}));
            expect(!load({public_pem, "\n", key, "\n", key}));
            expect(!load({key, "\n", public_pem, "\n", public_pem}));
            expect(!load({public_pem, "\n-----BEGIN ENCRYPTED PRIVATE KEY-----\nAQID\n-----END ENCRYPTED PRIVATE KEY-----"}));
            auto mismatch = load({fixture.export_pem().value(), "\n", key});
            expect(!mismatch && mismatch.error().code == crypto::key_errc::key_mismatch);
        }
    };

    "encrypted_pem_requires_an_explicit_password_and_a_matching_certificate"_test = [] {
        auto ctx = provider_context::create().value();
        auto signer = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
            crypto::key_export_policy::exportable).value();
        auto fixture = certificate_loader::load_file(ctx, "dotnet.pem").value();
        auto cert = with_subject_key(ctx, fixture, signer).export_pem().value();
        auto encrypted = signer.export_encrypted_pkcs8_pem({}, 2048).value();
        std::string pem(reinterpret_cast<const char*>(encrypted.bytes().data()), encrypted.bytes().size());
        auto pair = certificate_loader::load_encrypted_pem(cert, pem, {}).value();
        expect(pair.has_private_key());
        expect(!pair.get_private_key().value().export_encrypted_pkcs8({}, 2048));
        expect(!certificate_loader::load_pem(cert, pem));
        expect(!certificate_loader::load_encrypted_pem(cert, pem, as_bytes("wrong")));
        auto mismatch = certificate_loader::load_encrypted_pem(fixture.export_pem().value(), pem, {});
        expect(!mismatch && mismatch.error().code == crypto::key_errc::key_mismatch);
        expect(certificate_loader::load_combined_encrypted_pem(cert + "\n" + pem, {}).value().has_private_key());
        expect(certificate_loader::load_combined_encrypted_pem(pem + "\n" + cert, {}).value().has_private_key());
        expect(!certificate_loader::load_combined_encrypted_pem(pem + "\n" + cert + "\n" + pem, {}));
        auto plain = signer.export_unencrypted_pkcs8_pem().value();
        expect(!certificate_loader::load_encrypted_pem(cert,
            {reinterpret_cast<const char*>(plain.bytes().data()), plain.bytes().size()}, {}));
    };

    "pem_identity_files_are_explicit_bounded_and_independent_of_their_paths"_test = [] {
        constexpr auto bom = "\xef\xbb\xbf"sv;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            temporary_directory dir;
            auto cert_path = dir.path / "leaf.crt";
            auto key_path = dir.path / "leaf.prv";
            auto combined = dir.path / "identity.pem";
            auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
                crypto::key_export_policy::exportable).value();
            auto fixture = certificate_loader::load_file(ctx, "dotnet.pem").value();
            expect(fixture.source_path() == fs::absolute("dotnet.pem"));
            auto leaf = with_subject_key(ctx, fixture, key);
            expect(!leaf.source_path());
            auto cert = leaf.export_pem().value();
            auto plain = key.export_unencrypted_pkcs8_pem().value();
            auto encrypted = key.export_encrypted_pkcs8_pem({}, 2048).value();
            auto text = [](const secure_buffer& file) {
                return std::string_view(reinterpret_cast<const char*>(file.bytes().data()), file.bytes().size());
            };
            std::ofstream(cert_path, std::ios::binary) << bom << cert;
            auto missing = certificate_loader::load_pem_file(ctx, cert_path, key_path);
            expect(!missing && missing.error().code == errc::io_error);
            std::ofstream(key_path, std::ios::binary) << bom << text(plain);
            expect(!certificate_loader::load_pem_file(ctx, cert_path));
            expect(!certificate_loader::load_encrypted_pem_file(ctx, cert_path, {}, key_path));
            auto pair = certificate_loader::load_pem_file(ctx, cert_path, key_path).value();
            expect(pair.has_private_key() && pair.source_path() == cert_path && pair.selected_provider() == choice);
            expect(!pair.get_private_key().value().export_unencrypted_pkcs8());
            std::ofstream(combined, std::ios::binary) << bom << text(plain) << "\n" << cert;
            certificate_limits limits;
            limits.max_input_bytes = fs::file_size(combined);
            auto identity = certificate_loader::load_pem_file(ctx, combined, std::nullopt, limits).value();
            expect(identity.source_path() == combined && identity.has_private_key());
            auto same = certificate_loader::load_pem_file(ctx, combined, combined, limits);
            expect(same && same->has_private_key() && same->source_path() == combined);
            auto alias = dir.path / "alias.prv";
            fs::create_hard_link(combined, alias);
            expect(certificate_loader::load_pem_file(ctx, combined, alias, limits).has_value());
            --limits.max_input_bytes;
            auto over = certificate_loader::load_pem_file(ctx, combined, std::nullopt, limits);
            expect(!over && over.error().code == errc::limit_exceeded);
            std::ofstream(key_path, std::ios::binary) << bom << text(encrypted);
            expect(!certificate_loader::load_pem_file(ctx, cert_path, key_path));
            expect(certificate_loader::load_encrypted_pem_file(ctx, cert_path, {}, key_path).value().has_private_key());
            std::ofstream(combined, std::ios::binary) << cert << "\r\n" << text(encrypted);
            expect(certificate_loader::load_encrypted_pem_file(ctx, combined, {}).value().has_private_key());
            expect(!certificate_loader::load_encrypted_pem_file(ctx, combined, as_bytes("wrong")));
            expect(certificate_loader::load_encrypted_pem_file(ctx, combined, {}, combined).has_value());
            expect(!certificate_loader::load_encrypted_pem_file(ctx, combined, as_bytes("wrong"), combined));
            std::ofstream(combined, std::ios::app | std::ios::binary) << "\n" << cert;
            expect(!certificate_loader::load_encrypted_pem_file(ctx, combined, {}, combined));
            std::ofstream(key_path, std::ios::binary) << bom << std::string(32766, ' ');
            auto large = certificate_loader::load_pem_file(ctx, cert_path, key_path);
            expect(!large && large.error().code == errc::limit_exceeded);
            fs::remove(cert_path);
            fs::remove(key_path);
            auto scheme = crypto::signature_scheme::ecdsa_p256_sha256;
            auto signature = pair.get_private_key().value().sign(scheme, {}).value();
            expect(leaf.public_key().value().verify(scheme, {}, signature).value());
        }
    };

    "expired_dotnet_certificate_loads_without_trust_or_extensions"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "dotnet.pem").value();
            expect(cert.issuer().value() == "CN=SSC test issuer");
            expect(cert.subject().value() == "CN=leaf.example.test");
            expect(cert.serial_number().value() == "010203");
            expect(cert.get_name_info(name_type::dns_name).value() == "leaf.example.test");
            expect(cert.get_name_info(name_type::email_name).value().empty());
            auto entries = cert.extensions().value();
            expect(entries.size() == 0);
            expect(!cert.get_extension<basic_constraints>().value());
            expect(!entries.get<basic_constraints>().value());
            auto pem = cert.export_pem().value();
            auto reloaded = certificate_loader::load(ctx, as_bytes(pem)).value();
            expect(std::ranges::equal(reloaded.export_der(), cert.export_der()));
        }
    };

    "simple_name_prefers_the_display_rdn_then_alternative_email"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto empty = certificate_loader::load_file(ctx, "empty-subject.pem").value();
            expect(empty.subject().value().empty());
            expect(empty.get_name_info(name_type::simple_name).value() == "alt@example.test");
            expect(empty.get_name_info(name_type::simple_name, true).value() == "example");
            expect(empty.get_name_info(name_type::dns_name).value() == "san.example.test");
            auto bad = certificate_loader::load(ctx, changed(empty.export_der(), "alt@example.test", 1, 0)).value();
            auto fallback = bad.get_name_info(name_type::simple_name);
            expect(!fallback && fallback.error().code == certificate_errc::invalid_extension);

            auto person = certificate_loader::load_file(ctx, "personal-name.pem").value();
            expect(person.subject().value() == "L=Paris, SN=Surname, G=Given");
            expect(person.get_name_info(name_type::simple_name).value() == "Paris");
            expect(person.get_name_info(name_type::simple_name, true).value() == "US");
            expect(person.get_name_info(name_type::email_name).value() == "alt@example.test");
        }
    };

    "native_name_conversion_preserves_bmp_der"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "bmp-name.pem").value();
            auto name = cert.subject_name().value();
            const auto& cn = name.rdns().at(0).at(0);
            expect(cn.text == "A\xc3\xa9");
            expect(std::ranges::equal(cn.encoded_value, as_bytes("\x1e\x04\x00\x41\x00\xe9"sv)));
            expect(cert.get_name_info(name_type::simple_name).value() == "A\xc3\xa9");
            expect(cert.get_name_info(name_type::dns_name, true).value() == "A\xc3\xa9");
            expect(cert.subject().value() == "CN=A\xc3\xa9");
        }
    };

    "direct_extension_lookup_is_owning_and_strict"_test = [] {
        auto der = certificate_loader::load_file("certificate.pem").value().export_der();
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load(ctx, der).value();
            auto unknown = cert.find_extension("1.2.3.4").value().value();
            expect(unknown.critical && std::ranges::equal(unknown.value, as_bytes("\x04\x02\xca\xfe"sv)));
            expect(!cert.find_extension("1.2.3.5").value());
            auto invalid = cert.find_extension("2.05.29.17");
            expect(!invalid && invalid.error().code == errc::invalid_argument);
            auto basic = certificate_loader::load(ctx, der).value().get_extension<basic_constraints>().value().value();
            expect(basic.critical && basic.value.certificate_authority && basic.value.path_length == 0);
            auto raw = cert.extensions().value().find(basic_constraints::oid).value().value();
            expect(std::ranges::equal(raw.value, basic.raw_data));

            auto duplicate = certificate_loader::load(ctx, changed(der, "\x06\x03\x55\x1d\x25"sv, 4, 0x11)).value();
            auto repeated = duplicate.get_extension<subject_alternative_name>();
            expect(!repeated && repeated.error().code == certificate_errc::duplicate_extension);
            auto dns = duplicate.get_name_info(name_type::dns_name);
            expect(!dns && dns.error().code == certificate_errc::duplicate_extension);
            auto repeated_match = duplicate.matches_hostname("example.test");
            expect(!repeated_match && repeated_match.error().code == certificate_errc::duplicate_extension);
            auto malformed = certificate_loader::load(ctx, changed(der, "example.test"sv, 1, 0)).value();
            expect(malformed.find_extension(subject_alternative_name::oid).value().has_value());
            expect(!malformed.get_extension<subject_alternative_name>());
            expect(!malformed.get_name_info(name_type::dns_name));
            expect(!checked(malformed.matches_hostname("example.test")));
            auto invalid_ia5 = certificate_loader::load(ctx, changed(der, "example.test"sv, 1, 0xff)).value();
            auto match = invalid_ia5.matches_hostname("example.test");
            expect(!match && match.error().code == certificate_errc::invalid_extension);
        }
    };

    "structured_names_and_typed_extensions"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto [subject, issuer, entries] = [choice] {
                auto ctx = provider_context::create(choice).value();
                auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
                expect(cert.get_name_info(name_type::simple_name).value() == "SSC, Test");
                expect(cert.get_name_info(name_type::dns_name).value() == "example.test");
                expect(cert.get_name_info(name_type::dns_name, true).value() == "SSC, Test");
                expect(cert.get_name_info(name_type::email_name).value() == "user@example.test");
                expect(cert.get_name_info(name_type::url_name).value() == "https://example.test");
                return std::tuple{cert.subject_name().value(), cert.issuer_name().value(), cert.extensions().value()};
            }();
            auto name = distinguished_name::from_der(subject.encoded()).value();
            expect(std::ranges::equal(name.encoded(), issuer.encoded()));
            const auto& rdns = subject.rdns();
            expect(subject.format() == "OU=Two + CN=\"SSC, Test\", OU=One, O=SSC, C=US");
            expect(rdns.size() == 4 && rdns[3].size() == 2) << fatal;
            expect(rdns[2][0].text == "One" && rdns[3][0].text == "Two");
            expect(rdns[3][1].oid == "2.5.4.3" && rdns[3][1].text == "SSC, Test");
            expect(std::ranges::equal(rdns[3][1].encoded_value, as_bytes("\x0c\x09SSC, Test"sv)));
            expect(name.rdns().at(3).at(1).text == "SSC, Test");
            auto basic = entries.get<basic_constraints>().value().value();
            expect(basic.critical && basic.value.certificate_authority && basic.value.path_length == 0);
            auto raw = entries.find(basic_constraints::oid).value().value();
            expect(raw.critical && std::ranges::equal(raw.value, basic.raw_data));
            expect(!entries.find("1.2.3.5").value());
            auto invalid_oid = entries.find("2..5");
            expect(!invalid_oid && invalid_oid.error().code == errc::invalid_argument);
            auto usage = entries.get<key_usage>().value().value();
            expect(usage.value.has(key_usage_flags::digital_signature | key_usage_flags::key_cert_sign |
                key_usage_flags::crl_sign) && !usage.value.has(key_usage_flags::key_agreement));
            auto eku = entries.get<enhanced_key_usage>().value().value();
            expect(eku.value.purposes == std::vector<std::string>{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"});
            auto names = entries.get<subject_alternative_name>().value().value();
            const auto& san = names.value;
            expect(san.dns_names == std::vector<std::string>{"example.test"});
            expect(san.uris == std::vector<std::string>{"https://example.test"});
            expect(san.emails == std::vector<std::string>{"user@example.test"});
            expect(san.ip_addresses.size() == 2 && san.ip_addresses[0].size() == 4 &&
                san.ip_addresses[1].size() == 16);
            auto unknown = entries.find("1.2.3.4").value();
            expect(unknown && unknown->critical &&
                std::ranges::equal(unknown->value, as_bytes("\x04\x02\xca\xfe"sv)));
        }
    };

    "authority_identifier_retains_issuer_and_serial_padding"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "authority.pem").value();
            auto entries = cert.extensions().value();
            auto ski = entries.get<subject_key_identifier>().value().value();
            auto aki = entries.get<authority_key_identifier>().value().value();
            expect(!ski.critical && !aki.critical);
            expect(std::ranges::equal(aki.value.key_identifier.value(), ski.value.key_identifier));
            expect(aki.value.named_issuer.value().format() == cert.issuer().value());
            expect(aki.value.raw_issuer.value().at(0) == std::byte{0xa1});
            expect(crypto::to_hex(aki.value.serial_number.value()) == "0080FE");
            auto basic = entries.get<basic_constraints>().value().value();
            expect(basic.value.certificate_authority && !basic.value.path_length);
            auto usage = entries.get<key_usage>().value().value();
            expect(usage.value.has(key_usage_flags::key_agreement | key_usage_flags::decipher_only));
            expect(!usage.value.has(key_usage_flags::encipher_only));
        }
    };

    "pem_bundles_select_certificates_and_append_atomically"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto first = certificate_loader::load_file(ctx, "dotnet.pem").value().export_pem().value();
            auto second = certificate_loader::load_file(ctx, "authority.pem").value().export_pem().value();
            auto expected = first + "\n" + second + "\n" + first;
            auto spaced = second;
            spaced.insert(spaced.find('\n') + 5, " \t\r\n");
            auto mixed = "comment\r\n" + first + "\r\n-----BEGIN OTHER-----\nAQID\n-----END OTHER-----\n"
                "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n" + spaced +
                "\n-----BEGIN CERTIFICATE-----\n" + first + "\ntrailing text";
            auto certs = certificate_loader::load_pem_bundle(ctx, as_bytes(mixed)).value();
            expect(certs.selected_provider() == choice && certs.size() == 3);
            expect(certs.export_certificate_pems().value() == expected);
            expect(!certificate_loader::load(ctx, as_bytes(expected)));
            auto bad = first + "\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----";
            auto status = certs.import_from_pem(bad);
            expect(!status && status.error().code == certificate_errc::invalid_encoding);
            expect(certs.export_certificate_pems().value() == expected);
            certs.import_from_pem("no certificate here").value();
            certs.import_from_pem(second + "!!").value();
            certs.import_from_pem(second + "!").value();
            expect(certs.export_certificate_pems().value() == expected + "\n" + second);
            auto unicode = certificate_loader::load_pem_bundle(ctx, as_bytes(first + "\xc3\xa9")).value();
            expect(unicode.size() == 1);
            expect(certificate_loader::load_pem_bundle(ctx, as_bytes(first + "\xf0\x9f\x98\x81")).value().empty());
            certificate_collection_limits limits;
            limits.per_certificate.max_input_bytes = first.size();
            auto oversized = "-----BEGIN CERTIFICATE-----\n" + std::string(first.size(), '!') +
                "\n-----END CERTIFICATE-----\n" + first;
            expect(certificate_loader::load_pem_bundle(ctx, as_bytes(oversized), limits).value().size() == 1);
            --limits.per_certificate.max_input_bytes;
            auto limited = certificate_loader::load_pem_bundle(ctx, as_bytes(oversized), limits);
            expect(!limited && limited.error().code == errc::limit_exceeded);
        }
        expect(certificate_loader::load_pem_bundle({}).value().export_certificate_pems().value().empty());
    };

    "pkcs12_retains_one_signing_identity_and_public_certificates_across_providers"_test = [] {
        using enum crypto::signature_scheme;
        constexpr auto allow = crypto::key_export_policy::exportable;
        for (auto writer : {provider::cng, provider::openssl}) {
            if (!provider_context::available(writer)) continue;
            auto ctx = checked(provider_context::create(writer));
            for (auto scheme : {rsa_pss_sha256, ecdsa_p256_sha256}) {
                auto key = scheme == rsa_pss_sha256 ? checked(crypto::private_key::generate_rsa(ctx, 2048, allow))
                    : checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256, allow));
                auto request = checked(certificate_request::create("CN=SSC PFX", key, scheme));
                auto leaf = checked(request.create_self_signed(sys_seconds{}, sys_seconds{} + 24h));
                auto extra = checked(certificate_loader::load_file(ctx, "authority.pem"));
                certificate_collection bundle(ctx);
                checked(bundle.add(extra));
                checked(bundle.add(leaf));
                checked(bundle.add(extra));
                for (auto password : {""sv, "pfx-\xc3\xa9"sv}) {
                    auto output = checked(bundle.export_pkcs12(password));
                    for (auto reader : {provider::cng, provider::openssl}) {
                        if (!provider_context::available(reader)) continue;
                        auto target = checked(provider_context::create(reader));
                        auto loaded = checked(certificate_loader::load_pkcs12(target, output.bytes(), password));
                        expect(loaded.size() == 3);
                        expect(std::ranges::count_if(loaded, [&](const certificate& cert) {
                            return std::ranges::equal(cert.raw_data(), extra.raw_data());
                        }) == 2);
                        expect(std::ranges::count_if(loaded, &certificate::has_private_key) == 1) << fatal;
                        auto identity = *std::ranges::find_if(loaded, &certificate::has_private_key);
                        loaded.clear();
                        expect(std::ranges::equal(identity.raw_data(), leaf.raw_data()));
                        auto restored = checked(identity.get_private_key());
                        auto message = as_bytes("SSC\0PFX"sv);
                        auto signature = checked(restored.sign(scheme, message));
                        expect(checked(checked(leaf.public_key()).verify(scheme, message, signature)));
                        auto denied = identity.export_pkcs12(password);
                        expect(!denied && denied.error().code == crypto::key_errc::key_not_exportable);
                        auto wrong = certificate_loader::load_pkcs12(target, output.bytes(), "wrong");
                        expect(!wrong && wrong.error().code == certificate_errc::pkcs12_integrity_failed);
                    }
                }
            }
        }
    };

    "identity_files_are_private_create_only_and_reloadable"_test = [] {
        using enum crypto::signature_scheme;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = checked(provider_context::create(choice));
            temporary_directory dir;
            auto key = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
                crypto::key_export_policy::exportable));
            auto request = checked(certificate_request::create("CN=SSC file", key, ecdsa_p256_sha256));
            auto leaf = checked(request.create_self_signed(sys_seconds{}, sys_seconds{} + 24h));
            auto extra = checked(certificate_loader::load_file(ctx, "authority.pem"));
            auto pfx = dir.path / "identity.pfx";
            auto pem = dir.path / "combined.pem";
            auto password = as_bytes("binary\0password"sv);
            auto missing = extra.export_encrypted_pem_file(pem, password, 2048);
            expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
            expect(!leaf.export_pkcs12_file(pfx, "bad\0password"sv));
            expect(!leaf.export_encrypted_pem_file(pem, password, 0));
            expect(!leaf.export_pkcs12_file({}, ""));
            expect(!leaf.export_pkcs12_file(dir.path / "missing" / "leaf.pfx", ""));
            expect(fs::is_empty(dir.path));

            certificate_collection bundle(ctx);
            checked(bundle.add(extra));
            checked(bundle.add(leaf));
            bundle.export_pkcs12_file(pfx, "").value();
            leaf.export_encrypted_pem_file(pem, password, 2048).value();
            expect(!leaf.source_path());
#ifdef _WIN32
            const auto root = fs::absolute(dir.path);
            auto deep = root;
            if (root.native().size() < 227) deep /= std::wstring(227 - root.native().size(), L'd');
            fs::create_directories(deep);
            // The destination fits MAX_PATH, but the longer staging filename does not.
            auto short_name = deep / "x.pem";
            leaf.export_encrypted_pem_file(short_name, password, 2048).value();
            expect(certificate_loader::load_encrypted_pem_file(ctx, short_name, password).has_value());
            fs::remove(short_name);

            auto extended = deep.native();
            if (!extended.starts_with(LR"(\\?\)")) {
                extended = extended.starts_with(LR"(\\)") ? LR"(\\?\UNC\)" + extended.substr(2) : LR"(\\?\)" + extended;
            }
            auto long_name = fs::path(extended) / (std::wstring(48, L'a') + L".pfx");
            bundle.export_pkcs12_file(long_name, "pw").value();
            auto again = leaf.export_pkcs12_file(deep / long_name.filename(), "");
            expect(!again && again.error().code == store_errc::already_exists);
            auto loaded = checked(certificate_loader::load_pkcs12_file(ctx, long_name, "pw"));
            expect(loaded.size() == 2 && checked(loaded.contains(leaf)));
            for (const auto& file : {pem, long_name}) {
                auto stream = leaf.export_encrypted_pem_file(file.native() + L":stream", password, 2048);
                expect(!stream && stream.error().code == errc::invalid_argument);
            }
            fs::remove(long_name);
            if (deep != root) expect(fs::remove(deep));
#else
            for (const auto& path : {pfx, pem}) {
                expect(fs::status(path).permissions() == (fs::perms::owner_read | fs::perms::owner_write));
            }
            auto dangling = dir.path / "dangling.pfx";
            fs::create_symlink("missing.pfx", dangling);
            auto linked = leaf.export_pkcs12_file(dangling, "");
            expect(!linked && linked.error().code == store_errc::already_exists);
            expect(fs::is_symlink(dangling) && !fs::exists(dir.path / "missing.pfx"));
            fs::remove(dangling);
#endif
            auto collision = leaf.export_encrypted_pem_file(pfx, {}, 2048);
            expect(!collision && collision.error().code == store_errc::already_exists);
            auto other = leaf.export_pkcs12_file(pem, "other");
            expect(!other && other.error().code == store_errc::already_exists);
            expect(std::ranges::distance(fs::directory_iterator(dir.path)) == 2);
            auto saved = checked(certificate_loader::load_pkcs12_file(ctx, pfx, ""));
            expect(saved.size() == 2 && checked(saved.contains(extra)) && checked(saved.contains(leaf)));
            auto restored = checked(certificate_loader::load_encrypted_pem_file(ctx, pem, password));
            expect(restored.source_path() == pem && std::ranges::equal(leaf.raw_data(), restored.raw_data()));
            auto signature = checked(checked(restored.get_private_key()).sign(ecdsa_p256_sha256, password));
            expect(checked(checked(leaf.public_key()).verify(ecdsa_p256_sha256, password, signature)));
            auto denied = restored.export_pkcs12_file(dir.path / "denied.pfx", "");
            expect(!denied && denied.error().code == crypto::key_errc::key_not_exportable);
            expect(!fs::exists(dir.path / "denied.pfx"));
            auto snapshot = checked(checked(certificate_store::open_directory(ctx, dir.path)).certificates());
            expect(snapshot.size() == 1 && !snapshot.at(0).has_private_key());
        }
    };

    "pkcs12_rejects_ambiguous_identity_bad_integrity_and_excessive_work"_test = [] {
        auto ctx = provider_context::create().value();
        auto key = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256,
            crypto::key_export_policy::exportable));
        auto request = checked(certificate_request::create("CN=SSC PFX", key, crypto::signature_scheme::ecdsa_p256_sha256));
        auto leaf = checked(request.create_self_signed(sys_seconds{}, sys_seconds{} + 24h));
        auto output = checked(leaf.export_pkcs12("pw"));
        auto data = output.bytes();
        auto loaded = checked(certificate_loader::load_pkcs12(data, "pw", {}, crypto::key_export_policy::exportable));
        expect(loaded.at(0).get_private_key().value().export_unencrypted_pkcs8().has_value());
        temporary_directory dir;
        auto path = dir.path / "identity.pfx";
        leaf.export_pkcs12_file(path, "pw").value();
        auto from_file = checked(certificate_loader::load_pkcs12_file(ctx, path, "pw"));
        expect(from_file.at(0).source_path() == fs::absolute(path) && from_file.at(0).has_private_key());
        auto short_read = certificate_loader::load_pkcs12_file(path, "pw", {.max_input_bytes = fs::file_size(path) - 1});
        expect(!short_read && short_read.error().code == errc::limit_exceeded);
        auto duplicate = checked(certificate_loader::load(leaf.raw_data()));
        checked(loaded.add(duplicate));
        auto ambiguous = loaded.export_pkcs12("pw");
        expect(!ambiguous && ambiguous.error().code == certificate_errc::ambiguous_identity);
        expect(!duplicate.export_pkcs12("pw"));
        expect(!leaf.export_pkcs12("a\0b"sv));
        expect(!leaf.export_pkcs12("\xff"sv));
        expect(!certificate_loader::load_pkcs12(data, "pw", {.max_keys = 2}));
        expect(!certificate_loader::load_pkcs12(data.first(data.size() - 1), "pw"));
        pkcs12_loader_limits limits;
        limits.max_input_bytes = data.size();
        expect(certificate_loader::load_pkcs12(data, "pw", limits).has_value());
        for (auto field : {&pkcs12_loader_limits::max_input_bytes, &pkcs12_loader_limits::mac_iteration_limit,
            &pkcs12_loader_limits::max_keys, &pkcs12_loader_limits::max_certificates, &pkcs12_loader_limits::max_depth,
            &pkcs12_loader_limits::max_safes, &pkcs12_loader_limits::max_attributes,
            &pkcs12_loader_limits::individual_kdf_iteration_limit, &pkcs12_loader_limits::total_kdf_iteration_limit}) {
            limits = {};
            limits.*field = field == &pkcs12_loader_limits::max_input_bytes ? data.size() - 1 : 0;
            auto result = certificate_loader::load_pkcs12(data, "pw", limits);
            expect(!result && result.error().code == errc::limit_exceeded);
        }
        data[data.size() / 2] ^= std::byte{1};
        auto damaged = certificate_loader::load_pkcs12(data, "pw");
        expect(!damaged && damaged.error().code == certificate_errc::pkcs12_integrity_failed);
    };

    "certificates_only_pkcs7_round_trips_across_providers"_test = [] {
        for (auto writer : {provider::cng, provider::openssl}) {
            if (!provider_context::available(writer)) continue;
            auto ctx = provider_context::create(writer).value();
            certificate_collection certs(ctx);
            auto empty = certs.export_pkcs7().value();
            auto first = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto second = certificate_loader::load_file(ctx, "dotnet.pem").value();
            certs.add_range(std::array{first, second, first}).value();
            auto encoded = certs.export_pkcs7().value();
            auto pem = certs.export_pkcs7_pem().value();
            certificate_collection reordered(ctx);
            reordered.add_range(std::array{first, first, second}).value();
            expect(std::ranges::equal(reordered.export_pkcs7().value(), encoded));
            expect(std::ranges::equal(certs.at(1).raw_data(), second.raw_data()));
            expect(pem.starts_with("-----BEGIN PKCS7-----\n") && pem.ends_with("\n-----END PKCS7-----"));
            expect(!certificate_loader::load(ctx, encoded));
            for (auto reader : {provider::cng, provider::openssl}) {
                if (!provider_context::available(reader)) continue;
                auto target = provider_context::create(reader).value();
                expect(certificate_loader::load_pkcs7(target, empty).value().empty());
                for (byte_view input : {byte_view(encoded), as_bytes(pem)}) {
                    auto loaded = certificate_loader::load_pkcs7(target, input).value();
                    expect(loaded.selected_provider() == reader);
                    expect(std::ranges::is_permutation(certs, loaded, [](const certificate& a, const certificate& b) {
                        return std::ranges::equal(a.raw_data(), b.raw_data());
                    }));
                }
            }
            auto trailing = encoded;
            trailing.push_back(std::byte{});
            expect(!certificate_loader::load_pkcs7(ctx, trailing));
            expect(!certificate_loader::load_pkcs7(ctx, as_bytes(pem + "\n" + pem)));
            expect(!certificate_loader::load_pkcs7(ctx, first.raw_data()));
            expect(!certificate_loader::load_pkcs7(ctx, as_bytes(first.export_pem().value())));
        }
    };

    "pkcs7_rejects_content_crls_and_signers"_test = [] {
        const auto envelope = "\x30\x23\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x16\x30\x14"
            "\x02\x01\x01\x31\x00\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\x31\x00"sv;
        expect(certificate_loader::load_pkcs7(as_bytes(envelope)).value().empty());
        for (auto extra : {"\xa0\x03\x04\x01x"sv, "\xa1\x00"sv, "\x30\x00"sv}) {
            std::string message(envelope);
            for (auto offset : {1, 14, 16}) message[offset] += static_cast<char>(extra.size());
            if (extra.front() == '\x30') {
                message.back() = 2;
                message.append(extra);
            } else {
                if (extra.front() == '\xa0') message[23] += static_cast<char>(extra.size());
                message.insert(message.size() - 2, extra);
            }
            auto loaded = certificate_loader::load_pkcs7(as_bytes(message));
            expect(!loaded && loaded.error().code == certificate_errc::invalid_encoding);
        }
    };

    "collection_limits_apply_before_publishing_results"_test = [] {
        auto cert = certificate_loader::load_file("dotnet.pem").value();
        certificate_collection certs;
        certs.add_range(std::array{cert, cert}).value();
        auto pem = certs.export_certificate_pems().value();
        auto der = certs.export_pkcs7().value();
        for (bool bundle : {true, false}) {
            auto input = bundle ? as_bytes(pem) : byte_view(der);
            auto load = [&](certificate_collection_limits limits) {
                return bundle ? certificate_loader::load_pem_bundle(input, limits)
                              : certificate_loader::load_pkcs7(input, limits);
            };
            certificate_collection_limits exact{input.size(), 2};
            exact.per_certificate.max_der_bytes = cert.raw_data().size();
            expect(load(exact).value().size() == 2);
            for (auto member : {&certificate_collection_limits::max_input_bytes, &certificate_collection_limits::max_certificates}) {
                auto lower = exact;
                --(lower.*member);
                auto limited = load(lower);
                expect(!limited && limited.error().code == errc::limit_exceeded);
            }
            --exact.per_certificate.max_der_bytes;
            auto oversized = load(exact);
            expect(!oversized && oversized.error().code == errc::limit_exceeded);
            certificate_collection_limits raised;
            ++raised.max_certificates;
            auto invalid = load(raised);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        certificate_collection large;
        large.add_range(std::vector<certificate>(certificate_collection_limits{}.max_certificates + 1, cert)).value();
        auto too_many_pem = large.export_certificate_pems();
        auto too_many_der = large.export_pkcs7();
        expect(!too_many_pem && too_many_pem.error().code == errc::limit_exceeded);
        expect(!too_many_der && too_many_der.error().code == errc::limit_exceeded);
    };

    "standalone_collections_allow_duplicates_and_remove_the_first_match"_test = [] {
        certificate_collection defaults;
        expect(defaults.add(certificate_loader::load_file("dotnet.pem").value()).value() == 0);
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto other = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto copy = certificate_loader::load(ctx, leaf.raw_data()).value();
            certificate_collection certs(ctx);
            expect(certs.add(leaf).value() == 0);
            certs.add_range(std::array{other, copy}).value();
            expect(certs.find(by_common_name{"leaf.example.test"}).value().size() == 2);
            certs.remove(copy).value();
            expect(std::ranges::equal(certs.at(0).raw_data(), other.raw_data()));
            expect(certs.contains(leaf).value());
            auto missing = certs.remove_range(std::array{leaf, copy});
            expect(!missing && missing.error().code == store_errc::not_found);
            expect(certs.size() == 2 && certs.contains(copy).value());
            certs.add_range(certs).value();
            expect(certs.size() == 4 && std::ranges::equal(certs.at(2).raw_data(), other.raw_data()));
            auto selected = certs.find(by_common_name{"leaf.example.test"}).value();
            certs.remove_range(selected).value();
            expect(certs.size() == 2 && !certs.contains(leaf).value());
            certs.remove_range(certs).value();
            expect(certs.empty() && selected.size() == 2);
        }
    };

    "collection_edits_are_isolated_and_provider_checked"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto store = certificate_store::open_memory(ctx).value();
            store.add(cert).value();
            auto snapshot = store.certificates().value();
            auto copy = snapshot;
            expect(snapshot.add(snapshot.at(0)).value() == 1);
            expect(snapshot.size() == 2 && copy.size() == 1);
            snapshot.clear();
            expect(snapshot.empty() && snapshot.selected_provider() == choice);
            copy.remove(cert).value();
            expect(copy.empty() && store.certificates().value().contains(cert).value());

            auto other = choice == provider::cng ? provider::openssl : provider::cng;
            if (provider_context::available(other)) {
                auto foreign = certificate_loader::load(provider_context::create(other).value(), cert.raw_data()).value();
                auto mixed = snapshot.add_range(std::array{cert, foreign});
                expect(!mixed && mixed.error().code == errc::provider_mismatch && snapshot.empty());
                expect(snapshot.add(cert).value() == 0);
                auto removed = snapshot.remove(foreign);
                expect(!removed && removed.error().code == errc::provider_mismatch && snapshot.size() == 1);
            }
        }
    };

    "named_stores_reject_invalid_requests_without_fallback"_test = [] {
        auto bad_name = certificate_store::open(static_cast<store_name>(-1), store_location::current_user);
        auto bad_location = certificate_store::open(store_name::my, static_cast<store_location>(-1));
        auto bad_mode = certificate_store::open(store_name::my, store_location::current_user, static_cast<open_mode>(-1));
        expect(!bad_name && bad_name.error().code == errc::invalid_argument);
        expect(!bad_location && bad_location.error().code == errc::invalid_argument);
        expect(!bad_mode && bad_mode.error().code == errc::invalid_argument);
        for (auto location : {store_location::current_user, store_location::local_machine}) {
            if (provider_context::available(provider::openssl)) {
                auto ctx = provider_context::create(provider::openssl).value();
                auto unsupported = certificate_store::open(ctx, store_name::my, location);
                expect(!unsupported && unsupported.error().code == errc::not_supported);
            }
            for (auto name : {store_name::root, store_name::certificate_authority}) {
                auto denied = certificate_store::open(name, location, open_mode::read_write);
                expect(!denied && denied.error().code == (provider_context::available(provider::cng)
                    ? make_error_code(store_errc::read_only) : make_error_code(errc::not_supported)));
            }
        }
    };

    "directory_stores_refresh_without_mutating_earlier_snapshots"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            temporary_directory dir;
            auto store = certificate_store::open_directory(ctx, dir.path).value();
            expect(store.certificates().value().empty());
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto ca = certificate_loader::load_file(ctx, "authority.pem").value();
            fs::copy_file("authority.pem", dir.path / "b.CrT");
            write_der(dir.path / "a.der", leaf);
            fs::copy_file("dotnet.pem", dir.path / "c.PEM");
            fs::copy_file("certificate.pem", dir.path / "ignored.prv");
            fs::create_directory(dir.path / "nested");
            fs::copy_file("certificate.pem", dir.path / "nested" / "ignored.crt");
            auto snapshot = store.certificates().value();
            expect(snapshot.selected_provider() == choice && snapshot.size() == 2) << fatal;
            expect(std::ranges::equal(snapshot.at(0).raw_data(), leaf.raw_data()));
            expect(std::ranges::equal(snapshot.at(1).raw_data(), ca.raw_data()));
            expect(snapshot.at(0).source_path() == dir.path / "a.der");
            expect(snapshot.at(1).source_path() == dir.path / "b.CrT");
            auto memory = certificate_store::open_memory(ctx).value();
            memory.add(snapshot.at(0)).value();
            auto retained = memory.certificates().value();
            expect(retained.at(0).source_path().value() == dir.path / "a.der");
            auto add = store.add(leaf);
            auto install = store.import_identity(leaf);
            auto persist = store.import_identity(leaf, "unused");
            expect(!persist && persist.error().code == store_errc::read_only);
            auto remove = store.remove(ca);
            expect(!add && add.error().code == store_errc::read_only);
            expect(!install && install.error().code == store_errc::read_only);
            expect(!remove && remove.error().code == store_errc::read_only);
            fs::remove(dir.path / "b.CrT");
            write_der(dir.path / "d.cer", certificate_loader::load_file(ctx, "certificate.pem").value());
            auto refreshed = store.certificates().value();
            expect(refreshed.size() == 2 && refreshed.find(by_dns_san{"example.test"}).value().size() == 1);
            expect(!refreshed.contains(ca).value() && snapshot.contains(ca).value());
            fs::copy_file("dotnet.pem", dir.path / "e.pem");
            std::ofstream(dir.path / "e.pem", std::ios::app)
                << "\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
            auto incomplete = store.certificates();
            expect(!incomplete && incomplete.error().code == certificate_errc::invalid_encoding);
        }
    };

    "pem_files_skip_one_utf8_bom_without_losing_the_first_certificate"_test = [] {
        constexpr auto bom = "\xef\xbb\xbf"sv;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto first = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto second = certificate_loader::load_file(ctx, "authority.pem").value();
            temporary_directory dir;
            auto path = dir.path / "cert.pem";
            auto text = std::string(bom) + first.export_pem().value();
            std::ofstream(path, std::ios::binary) << text;
            certificate_limits limits;
            limits.max_input_bytes = text.size();
            auto loaded = certificate_loader::load_file(ctx, path, limits);
            expect(loaded && std::ranges::equal(loaded->raw_data(), first.raw_data()));
            --limits.max_input_bytes;
            auto over = certificate_loader::load_file(ctx, path, limits);
            expect(!over && over.error().code == errc::limit_exceeded);
            expect(!certificate_loader::load(ctx, as_bytes(text)));

            text += "\n" + second.export_pem().value();
            std::ofstream(path, std::ios::binary) << text;
            expect(!certificate_loader::load_file(ctx, path));
            directory_store_limits budget;
            budget.max_input_bytes = text.size();
            auto scan = [&] {
                return certificate_store::open_directory(ctx, dir.path, open_mode::read_only, budget).value().certificates();
            };
            auto certs = scan().value();
            expect(certs.size() == 2) << fatal;
            expect(std::ranges::equal(certs.at(0).raw_data(), first.raw_data()));
            expect(std::ranges::equal(certs.at(1).raw_data(), second.raw_data()));
            --budget.max_input_bytes;
            auto limited = scan();
            expect(!limited && limited.error().code == errc::limit_exceeded);

            std::ofstream binary(path, std::ios::binary);
            binary << bom;
            auto der = first.raw_data();
            binary.write(reinterpret_cast<const char*>(der.data()), static_cast<std::streamsize>(der.size()));
            binary.close();
            auto prefixed_der = certificate_loader::load_file(ctx, path);
            expect(!prefixed_der && prefixed_der.error().code == certificate_errc::invalid_encoding);
        }
    };

    "directory_stores_read_public_bundles_once_per_physical_file"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto ca = certificate_loader::load_file(ctx, "authority.pem").value();
            temporary_directory dir;
            auto path = dir.path / "bundle.crt";
            auto text = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n" +
                leaf.export_pem().value() + "\n" + ca.export_pem().value() + "\n" + leaf.export_pem().value();
            std::ofstream(path, std::ios::binary) << text;
            fs::create_hard_link(path, dir.path / "alias.pem");
            auto scan = [&](directory_store_limits limits) {
                return certificate_store::open_directory(ctx, dir.path, open_mode::read_only, limits).value().certificates();
            };
            directory_store_limits exact{2, 2 * leaf.raw_data().size() + ca.raw_data().size(), 3, text.size()};
            auto snapshot = scan(exact).value();
            expect(snapshot.selected_provider() == choice && snapshot.size() == 2) << fatal;
            expect(std::ranges::equal(snapshot.at(0).raw_data(), leaf.raw_data()));
            expect(std::ranges::equal(snapshot.at(1).raw_data(), ca.raw_data()));
            for (auto member : {&directory_store_limits::max_files, &directory_store_limits::max_input_bytes,
                     &directory_store_limits::max_der_bytes, &directory_store_limits::max_certificates}) {
                auto lower = exact;
                --(lower.*member);
                auto limited = scan(lower);
                expect(!limited && limited.error().code == errc::limit_exceeded);
            }
            fs::remove(dir.path / "alias.pem");
            fs::copy_file(path, dir.path / "alias.pem");
            auto distinct_copy = scan(exact);
            expect(!distinct_copy && distinct_copy.error().code == errc::limit_exceeded);
            fs::remove(dir.path / "alias.pem");
            std::ofstream(path) << "no certificates";
            auto invalid = scan(exact);
            expect(!invalid && invalid.error().code == certificate_errc::invalid_encoding);
        }
    };

    "directory_store_requires_an_existing_readable_directory_and_bounds_each_scan"_test = [] {
        temporary_directory dir;
        auto path = dir.path / "store";
        auto missing = certificate_store::open_directory(path);
        expect(!missing && missing.error().code == store_errc::store_not_found && !fs::exists(path));
        expect(!certificate_store::open_directory("certificate.pem"));
        expect(!certificate_store::open_directory(fs::path{}));
        fs::create_directory(path);
        auto writable = certificate_store::open_directory(path, open_mode::read_write);
        expect(!writable && writable.error().code == store_errc::read_only);
        auto cert = certificate_loader::load_file("certificate.pem").value();
        auto size = cert.raw_data().size();
        fs::copy_file("certificate.pem", path / "one.pem");
        write_der(path / "two.der", cert);
        auto scan = [&](directory_store_limits limits) {
            return certificate_store::open_directory(path, open_mode::read_only, limits).value().certificates();
        };
        expect(scan({2, 2 * size}).value().size() == 1);
        auto files = scan({1, 2 * size});
        auto bytes = scan({2, 2 * size - 1});
        expect(!files && files.error().code == errc::limit_exceeded);
        expect(!bytes && bytes.error().code == errc::limit_exceeded);
        directory_store_limits raised;
        ++raised.max_files;
        auto invalid = certificate_store::open_directory(path, open_mode::read_only, raised);
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        auto store = certificate_store::open_directory(path).value();
        fs::rename(path, dir.path / "old");
        auto gone = store.certificates();
        expect(!gone && gone.error().code == store_errc::store_not_found);
    };

    "directory_store_follows_file_links_and_ignores_dangling_links"_test = [] {
        temporary_directory dir;
        auto path = dir.path / "store";
        fs::create_directory(path);
        auto cert = certificate_loader::load_file("certificate.pem").value();
        fs::copy_file("certificate.pem", dir.path / "external");
        std::error_code ec;
        fs::create_symlink(fs::path("..") / "external", path / "link.pem", ec);
#ifdef _WIN32
        if (ec.value() == 1314) { // ERROR_PRIVILEGE_NOT_HELD without Developer Mode
            std::cout << "Windows file symlinks unavailable: " << ec.message() << '\n';
            return;
        }
#endif
        expect(!ec) << fatal;
        fs::create_symlink("link.pem", path / "alias.crt");
        fs::create_symlink("missing", path / "dangling.cer");
        auto store = certificate_store::open_directory(path, open_mode::read_only, {2, cert.raw_data().size(), 1}).value();
        auto snapshot = store.certificates().value();
        expect(snapshot.size() == 1 && snapshot.find(by_dns_san{"example.test"}).value().size() == 1);
        fs::remove(dir.path / "external");
        expect(store.certificates().value().empty());
    };

    "memory_store_uses_exact_der_and_owning_snapshots"_test = [] {
        static_assert(std::movable<certificate_store> && !std::copyable<certificate_store>);
        static_assert(std::ranges::random_access_range<const certificate_collection>);
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            auto snapshot = [&] {
                auto store = certificate_store::open_memory(ctx).value();
                auto empty = store.certificates().value();
                auto install = store.import_identity(cert);
                expect(!install && install.error().code == errc::not_supported);
                auto persist = store.import_identity(cert, "unused");
                expect(!persist && persist.error().code == errc::not_supported);
                store.add(cert).value();
                auto copy = certificate_loader::load(ctx, cert.raw_data()).value();
                auto duplicate = store.add(copy);
                expect(!duplicate && duplicate.error().code == store_errc::already_exists);
                auto other = cert.export_der();
                other.back() ^= std::byte{1}; // Same issuer, serial, subject and expiry, distinct DER.
                store.add(certificate_loader::load(ctx, other).value()).value();
                auto both = store.certificates().value();
                auto moved = std::move(store);
                auto closed = store.certificates();
                expect(!closed && closed.error().code == errc::invalid_state);
                expect(!store.add(cert) && !store.remove(cert));
                moved.remove(copy).value();
                auto missing = moved.remove(cert);
                expect(!missing && missing.error().code == store_errc::not_found);
                auto remaining = moved.certificates().value();
                expect(empty.empty() && remaining.size() == 1);
                expect(std::ranges::equal(remaining.at(0).raw_data(), other));
                return both;
            }();
            auto matches = snapshot.find(by_common_name{"ssc, TEST"}).value();
            expect(matches.selected_provider() == choice && matches.size() == 2);
            expect(std::ranges::equal(matches.at(0).raw_data(), cert.raw_data()));
            expect(!std::ranges::equal(matches.at(1).raw_data(), cert.raw_data()));
            expect(matches.at(1).not_after().value() == cert.not_after().value());
            auto other = choice == provider::cng ? provider::openssl : provider::cng;
            if (provider_context::available(other)) {
                auto store = certificate_store::open_memory(provider_context::create(other).value()).value();
                auto add = store.add(cert);
                auto install = store.import_identity(cert);
                auto persist = store.import_identity(cert, "unused");
                expect(!persist && persist.error().code == errc::provider_mismatch);
                auto remove = store.remove(cert);
                expect(!add && add.error().code == errc::provider_mismatch);
                expect(!install && install.error().code == errc::provider_mismatch);
                expect(!remove && remove.error().code == errc::provider_mismatch);
                expect(store.certificates().value().empty());
            }
        }
    };

    "memory_store_preserves_per_entry_limits_and_independent_order"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            certificate_limits limits;
            limits.max_depth = 6; // Enough for the certificate, not the AKI's nested issuer name.
            auto authority = certificate_loader::load_file(ctx, "authority.pem", limits).value();
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto first = certificate_store::open_memory(ctx).value();
            first.add(authority).value();
            first.add(leaf).value();
            auto original = first.certificates().value();
            auto reversed = [&] {
                auto second = certificate_store::open_memory(ctx).value();
                second.add(original.at(1)).value();
                second.add(original.at(0)).value();
                return second.certificates().value();
            }();
            auto unchanged = first.certificates().value();
            expect(std::ranges::equal(unchanged.at(0).raw_data(), authority.raw_data()));
            expect(std::ranges::equal(reversed.at(0).raw_data(), leaf.raw_data()));
            first.remove(reversed.at(1)).value();
            first.add(certificate_loader::load_file(ctx, "authority.pem").value()).value();
            auto renewed = first.certificates().value();
            expect(std::ranges::equal(renewed.at(0).raw_data(), leaf.raw_data()));
            expect(renewed.at(1).get_extension<authority_key_identifier>().value().has_value());
            auto limited = original.at(0).get_extension<authority_key_identifier>();
            expect(!limited && limited.error().code == errc::limit_exceeded);
            auto copied = reversed.at(1).get_extension<authority_key_identifier>();
            expect(!copied && copied.error().code == errc::limit_exceeded);
        }
    };

    "collection_search_preserves_identity_and_inclusive_validity"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto store = certificate_store::open_memory(ctx).value();
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            store.add(leaf).value();
            store.add(cert).value();
            auto all = store.certificates().value();
            auto subject = leaf.subject_name().value();
            auto issuer = leaf.issuer_name().value();
            expect(all.find(by_subject{subject}).value().size() == 1);
            expect(all.find(by_issuer{subject}).value().empty());
            auto issued = all.find(by_issuer{issuer}).value();
            expect(issued.find(by_serial_number{leaf.serial_number_bytes().value()}).value().size() == 1);
            expect(issued.find(by_serial_number{cert.serial_number_bytes().value()}).value().empty());
            expect(all.find(by_serial_number{cert.serial_number_bytes().value()}).value().size() == 1);
            expect(all.find(by_serial_number{cert.normalized_serial_number().value()}).value().size() == 1);
            expect(all.find(by_common_name{"leaf.example"}).value().empty());
            expect(all.find(by_dns_san{"leaf.example.test"}).value().empty());
            expect(all.find(by_dns_san{"EXAMPLE.TEST"}).value().size() == 1);
            expect(all.find(by_dns_san{"*.test"}).value().empty());
            expect(all.find(valid_at{leaf.not_before().value() - seconds{1}}).value().empty());
            expect(all.find(valid_at{leaf.not_after().value()}).value().size() == 2);
            expect(all.find(valid_at{leaf.not_after().value() + seconds{1}}).value().size() == 1);
            auto malformed = changed(cert.export_der(), "example.test"sv, 1, 0);
            store.add(certificate_loader::load(ctx, malformed).value()).value();
            auto incomplete = store.certificates().value().find(by_dns_san{"example.test"});
            expect(!incomplete && incomplete.error().code == certificate_errc::invalid_extension);
        }
    };

    "common_name_search_continues_past_an_undecodable_subject"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
            auto malformed = changed(leaf.export_der(), "leaf.example.test"sv, 4, 0);
            auto candidate = certificate_loader::load(ctx, malformed).value();
            if (choice == provider::cng) {
                auto subject = candidate.subject_name();
                expect(!subject && subject.error().code == certificate_errc::invalid_encoding) << fatal;
            }
            certificate_collection all(ctx);
            all.add_range(std::array{candidate, leaf}).value();
            auto found = all.find(by_common_name{"leaf.example.test"}).value();
            expect(found.size() == 1) << fatal;
            expect(std::ranges::equal(found.at(0).raw_data(), leaf.raw_data()));
            expect(all.find(by_common_name{"leaf"}).value().empty());
        }
    };

    "algorithm_aware_thumbprints_and_invalid_filters"_test = [] {
        using enum crypto::hash_algorithm;
        auto empty = certificate_store::open_memory().value().certificates().value();
        auto invalid = empty.find(by_fingerprint{{static_cast<crypto::hash_algorithm>(99), bytes(32)}});
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        expect(empty.find(by_fingerprint{{sha256, bytes(31)}}).value().empty());
        expect(!empty.find_by_thumbprint(sha256, std::string(64, 'z')));
        expect(!empty.find_by_thumbprint(sha256, std::string(65, 'a')));
        expect(!empty.find_by_thumbprint(sha256, "0z"));
        expect(empty.find_by_thumbprint(sha384, bytes(32)).value().empty());
        expect(empty.find_by_legacy_sha1_thumbprint(bytes(19)).value().empty());
        expect(!empty.find_by_legacy_sha1_thumbprint(std::string(41, 'a')));
        expect(!empty.find_by_legacy_sha1_thumbprint(std::string(40, 'z')));
        expect(!empty.find(by_serial_number{}) && !empty.find(by_common_name{}));
        expect(!empty.find(by_dns_san{"bad name"}) && !empty.find(by_subject{}));
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto store = certificate_store::open_memory(ctx).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            store.add(cert).value();
            auto all = store.certificates().value();
            auto legacy = cert.legacy_sha1_thumbprint().value();
            expect(crypto::to_hex(legacy) == "093C7A02682254506A483E1D9ED309D6A227BD55");
            expect(all.find_by_legacy_sha1_thumbprint(legacy).value().size() == 1);
            expect(all.find_by_legacy_sha1_thumbprint("093c7a02682254506a483e1d9ed309d6a227bd55").value().size() == 1);
            expect(all.find_by_thumbprint(sha256, legacy).value().empty());
            expect(all.find_by_legacy_sha1_thumbprint("09").value().empty());
            auto oversized = all.find_by_thumbprint(sha512, std::string(130, 'a')).value();
            expect(oversized.empty() && oversized.selected_provider() == choice);
            legacy.front() ^= std::byte{1};
            expect(all.find_by_legacy_sha1_thumbprint(legacy).value().empty());
            for (auto algorithm : {sha256, sha384, sha512}) {
                auto id = cert.fingerprint(algorithm).value();
                expect(all.find(by_fingerprint{id}).value().size() == 1);
                auto hex = crypto::to_hex(id.value);
                for (auto& c : hex) if (c >= 'A' && c <= 'F') c += 'a' - 'A';
                expect(all.find_by_thumbprint(algorithm, hex).value().size() == 1);
                id.value.back() ^= std::byte{1};
                auto missing = all.find_by_thumbprint(algorithm, id.value).value();
                expect(missing.empty() && missing.selected_provider() == choice);
            }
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
            auto issuer = changed_cert.issuer_name().value();
            const auto& attr = issuer.rdns().at(3).at(1);
            expect(attr.text == "\xc3\xa9" "C, Test");
            expect(std::ranges::equal(attr.encoded_value, as_bytes("\x0c\x09\xc3\xa9" "C, Test"sv)));
            auto malformed = certificate_loader::load(ctx, as_bytes(pem));
            expect(!malformed && malformed.error().code == certificate_errc::invalid_encoding);
            auto extra = der;
            extra.insert(extra.end(), der.begin(), der.end());
            auto multiple = certificate_loader::load(ctx, extra);
            expect(!multiple && multiple.error().code == certificate_errc::invalid_encoding);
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
            expect(!san && san.error().code == certificate_errc::invalid_extension);
            auto bad_usage = load(changed(der, "\x03\x02\x01\x86"sv, 2, 2));
            auto usage = bad_usage.get<key_usage>();
            expect(!usage && usage.error().code == certificate_errc::invalid_extension);
            auto wrong_tag = load(changed(der, "\x03\x02\x01\x86"sv, 0, 4)).get<key_usage>();
            expect(!wrong_tag && wrong_tag.error().code == certificate_errc::invalid_extension) << fatal;
            const auto& failure = wrong_tag.error();
            expect(failure.source == (choice == provider::cng ? error_source::crypt32 : error_source::openssl));
            expect(failure.native_code != 0 && !failure.operation.empty());
            auto bad_flag = load(changed(der, "\x30\x06\x01\x01\xff\x02\x01\x00"sv, 4, 1));
            auto constraints = bad_flag.get<basic_constraints>();
            expect(!constraints && constraints.error().code == certificate_errc::invalid_extension);
            auto duplicate = load(changed(der, "\x06\x03\x55\x1d\x25"sv, 4, 0x11));
            expect(!duplicate.find(subject_alternative_name::oid));
            expect(std::ranges::count(duplicate, "2.5.29.17", &extension::oid) == 2);
            auto repeated = duplicate.get<subject_alternative_name>();
            expect(!repeated && repeated.error().code == certificate_errc::duplicate_extension);
        }
    };

    "strict_single_certificate_and_bounded_reads"_test = [] {
        auto cert = certificate_loader::load_file("certificate.pem").value();
        auto der = cert.export_der();
        auto pem = cert.export_pem().value();
        auto reject = [](byte_view input) {
            auto loaded = certificate_loader::load(input);
            expect(!loaded && loaded.error().code == certificate_errc::invalid_encoding);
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
