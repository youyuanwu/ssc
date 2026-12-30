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
            auto malformed = certificate_loader::load(ctx, changed(der, "example.test"sv, 1, 0)).value();
            expect(malformed.find_extension(subject_alternative_name::oid).value().has_value());
            expect(!malformed.get_extension<subject_alternative_name>());
            expect(!malformed.get_name_info(name_type::dns_name));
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
                auto remove = store.remove(cert);
                expect(!add && add.error().code == errc::provider_mismatch);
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

    "algorithm_aware_thumbprints_and_invalid_filters"_test = [] {
        using enum crypto::hash_algorithm;
        auto empty = certificate_store::open_memory().value().certificates().value();
        auto invalid = empty.find(by_fingerprint{{sha256, bytes(31)}});
        expect(!invalid && invalid.error().code == errc::invalid_argument);
        expect(!empty.find_by_thumbprint(sha256, std::string(64, 'z')));
        expect(!empty.find_by_thumbprint(sha256, std::string(65, 'a')));
        expect(!empty.find_by_thumbprint(sha384, bytes(32)));
        expect(!empty.find(by_serial_number{}) && !empty.find(by_common_name{}));
        expect(!empty.find(by_dns_san{"bad name"}) && !empty.find(by_subject{}));
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto store = certificate_store::open_memory(ctx).value();
            auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
            store.add(cert).value();
            auto all = store.certificates().value();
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
