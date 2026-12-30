import ssc.cms;

import std;

using namespace ssc;
using namespace ssc::x509;

static void text(std::string_view key, std::string_view value)
{
    std::cout << key << '=' << crypto::to_hex(std::as_bytes(std::span(value))) << '\n';
}

static std::string fingerprints(const certificate_collection& matches, bool sort = true)
{
    std::vector<std::string> values;
    for (const auto& cert : matches) values.push_back(cert.fingerprint_hex(crypto::hash_algorithm::sha256).value());
    if (sort) std::ranges::sort(values);
    std::string result;
    for (const auto& value : values) {
        if (!result.empty()) result += ',';
        result += value;
    }
    return result;
}

static void ids(std::string_view key, const certificate_collection& matches, bool sort = true)
{
    std::cout << key << '=' << fingerprints(matches, sort) << '\n';
}

static void inspect_stores(const provider_context& ctx)
{
    constexpr auto sha256 = crypto::hash_algorithm::sha256;
    for (auto location : {store_location::current_user, store_location::local_machine}) {
        for (auto name : {store_name::root, store_name::certificate_authority}) {
            auto snapshot = certificate_store::open(ctx, name, location).value().certificates().value();
            auto all = fingerprints(snapshot);
            auto digest = crypto::hash(ctx, sha256, std::as_bytes(std::span(all))).value();
            auto hits = snapshot.empty() ? 0 : snapshot.find_by_thumbprint(sha256, all.substr(0, 64)).value().size();
            std::cout << (location == store_location::current_user ? "CurrentUser." : "LocalMachine.")
                << (name == store_name::root ? "Root" : "CertificateAuthority") << '='
                << snapshot.size() << ':' << crypto::to_hex(digest.value) << ':' << hits << '\n';
        }
    }
}

static void exchange(const provider_context& ctx, const certificate_collection& collection,
    std::string_view pem, std::string_view pkcs7)
{
    certificate_collection imported(ctx);
    imported.import_from_pem(pem).value();
    ids("Bundle.Import", imported, false);
    auto exported = collection.export_certificate_pems().value();
    text("Bundle.Export", exported);
    auto malformed = imported.import_from_pem(exported + "\n-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----");
    if (!malformed && malformed.error().code == certificate_errc::invalid_encoding) {
        ids("Bundle.Rollback", imported, false);
    }
    ids("Pkcs7.Import", certificate_loader::load_pkcs7(ctx, std::as_bytes(std::span(pkcs7))).value());
    std::cout << "Pkcs7.Export=" << crypto::to_hex(collection.export_pkcs7().value()) << '\n';
    text("Pkcs7.ExportPem", collection.export_pkcs7_pem().value());
}

static void inspect(const certificate_collection& collection)
{
    const auto& cert = collection.at(0);
    std::cout << "provider=" << (cert.selected_provider() == provider::cng ? "cng" : "openssl") << '\n';
    std::cout << "DER=" << crypto::to_hex(cert.raw_data()) << '\n';
    text("PEM", cert.export_pem().value());
    std::cout << "Version=" << cert.version() << '\n';
    std::cout << "SignatureAlgorithm=" << cert.signature_algorithm().value() << '\n';
    auto key = cert.public_key().value();
    std::cout << "PublicKey.Oid=" << key.algorithm() << '\n';
    auto bits = key.key_size();
    if (bits) std::cout << "PublicKey.Size=" << *bits << '\n';
    else if (bits.error().code != errc::not_supported) throw std::bad_expected_access<error>(bits.error());
    std::cout << "SPKI=" << crypto::to_hex(key.export_subject_public_key_info()) << '\n';
    text("SPKI.PEM", key.export_subject_public_key_info_pem().value());
    auto pin = key.spki_fingerprint(crypto::hash_algorithm::sha256).value();
    std::cout << "SPKI.SHA256=" << crypto::to_hex(pin.value) << '\n';
    std::cout << "SerialNumber=" << cert.serial_number().value() << '\n';
    std::cout << "SerialNumberBytes=" << crypto::to_hex(cert.serial_number_bytes().value()) << '\n';
    auto sha256 = cert.fingerprint_hex(crypto::hash_algorithm::sha256).value();
    std::cout << "SHA256=" << sha256 << '\n';
    ids("Find.Thumbprint", collection.find_by_thumbprint(crypto::hash_algorithm::sha256, sha256).value());
    auto legacy = cert.legacy_sha1_thumbprint().value();
    std::cout << "LegacyThumbprint=" << crypto::to_hex(legacy) << '\n';
    ids("Find.LegacyThumbprint", collection.find_by_legacy_sha1_thumbprint(legacy).value());
    ids("Find.Serial", collection.find(by_serial_number{cert.serial_number_bytes().value()}).value());
    ids("Find.NotBefore", collection.find(valid_at{cert.not_before().value()}).value());
    ids("Find.NotAfter", collection.find(valid_at{cert.not_after().value()}).value());
    certificate_collection edited(provider_context::create(collection.selected_provider()).value());
    edited.add_range(collection).value();
    std::cout << "Collection.AddIndex=" << edited.add(cert).value() << '\n';
    edited.remove(cert).value();
    ids("Collection.AfterRemove", edited, false);
    edited.remove_range(collection).value();
    std::cout << "Collection.Remaining=" << edited.size() << '\n';
    std::cout << "NotBefore=" << cert.not_before().value().time_since_epoch().count() << '\n';
    std::cout << "NotAfter=" << cert.not_after().value().time_since_epoch().count() << '\n';
    text("Subject", cert.subject().value());
    text("Issuer", cert.issuer().value());
    text("SimpleName", cert.get_name_info(name_type::simple_name).value());
    text("Issuer.SimpleName", cert.get_name_info(name_type::simple_name, true).value());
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

static std::string_view pem_text(const secure_buffer& input)
{
    return {reinterpret_cast<const char*>(input.bytes().data()), input.bytes().size()};
}

static bytes decode_hex(std::string_view hex);

static void check_signed_cms(const provider_context& ctx, crypto::signature_scheme scheme,
    const certificate& expected, const certificate& signer)
{
    using namespace std::string_view_literals;
    auto data = std::as_bytes(std::span("SSC\0signed\r\nbinary\n"sv));
    for (auto mode : {cms::signature_mode::attached, cms::signature_mode::detached}) {
        std::string hex;
        if (!std::getline(std::cin, hex, '\0')) throw std::runtime_error("Expected .NET SignedData");
        auto message = decode_hex(hex);
        auto attached = mode == cms::signature_mode::attached;
        auto result = (attached ? cms::check_signature(ctx, message) :
            cms::check_detached_signature(ctx, message, data)).value();
        if (!result.signature_valid || result.scheme != scheme ||
            !std::ranges::equal(result.signer.raw_data(), expected.raw_data()) ||
            !std::ranges::equal(result.content, attached ? data : byte_view{})) {
            throw std::runtime_error("Unexpected .NET SignedData verification result");
        }
        std::cout << crypto::to_hex(cms::sign(data, signer, mode, scheme).value()) << std::endl;
    }
    if (scheme == crypto::signature_scheme::rsa_pss_sha256) {
        for (auto reason : {"missing certificate", "multiple signers"}) {
            std::string hex;
            if (!std::getline(std::cin, hex, '\0')) throw std::runtime_error("Expected unsupported .NET SignedData");
            auto result = cms::check_signature(ctx, decode_hex(hex));
            if (result || result.error().code != cms::errc::invalid_signed_data) {
                throw std::runtime_error(std::format("Expected SignedData rejection: {}", reason));
            }
        }
    }
}

static void check_pkcs12(const provider_context& ctx, crypto::signature_scheme scheme,
    const certificate& issuer, const certificate& identity)
{
    constexpr auto password = "SSC-\xc3\xa9";
    auto read = [] {
        std::string hex;
        if (!std::getline(std::cin, hex, '\0')) throw std::runtime_error("Expected .NET PFX");
        return decode_hex(hex);
    };
    auto received = certificate_loader::load_pkcs12(ctx, read(), password).value();
    if (received.size() != 2 || !received.contains(issuer).value() || !received.contains(identity).value()) {
        throw std::runtime_error("Unexpected .NET PFX certificate set");
    }
    for (const auto& cert : received) {
        if (cert.has_private_key() != std::ranges::equal(cert.raw_data(), issuer.raw_data())) {
            throw std::runtime_error("Unexpected .NET PFX key association");
        }
    }
    certificate_collection bundle(ctx);
    (void)bundle.add(identity).value();
    (void)bundle.add(issuer).value();
    auto output = bundle.export_pkcs12(password).value();
    std::cout << crypto::to_hex(output.bytes()) << std::endl;

    auto nested = read();
    pkcs12_loader_limits limits;
    limits.mac_iteration_limit = 29;
    limits.individual_kdf_iteration_limit = 71;
    limits.total_kdf_iteration_limit = 37 + 71;
    auto loaded = certificate_loader::load_pkcs12(ctx, nested, password, limits).value();
    if (!loaded.at(0).has_private_key()) throw std::runtime_error("Missing nested PFX key");
    for (auto field : {&pkcs12_loader_limits::mac_iteration_limit, &pkcs12_loader_limits::individual_kdf_iteration_limit,
        &pkcs12_loader_limits::total_kdf_iteration_limit}) {
        auto lower = limits;
        --(lower.*field);
        auto result = certificate_loader::load_pkcs12(ctx, nested, password, lower);
        if (result || result.error().code != errc::limit_exceeded) throw std::runtime_error("PFX work limit");
    }
    auto mismatch = certificate_loader::load_pkcs12(ctx, read(), password);
    auto multiple = certificate_loader::load_pkcs12(ctx, read(), password);
    auto legacy = certificate_loader::load_pkcs12(ctx, read(), password);
    auto sha1 = certificate_loader::load_pkcs12(ctx, read(), password);
    if (mismatch || mismatch.error().code != crypto::key_errc::key_mismatch ||
        multiple || multiple.error().code != errc::limit_exceeded) throw std::runtime_error("PFX identity limits");
    if (legacy || legacy.error().code != errc::not_supported || sha1 || sha1.error().code != errc::not_supported) {
        throw std::runtime_error("Expected legacy PFX rejection");
    }
    if (scheme == crypto::signature_scheme::ecdsa_p256_sha256) {
        for (auto form : {"null", "empty"}) {
            auto data = read();
            auto restored = certificate_loader::load_pkcs12(ctx, data, "", limits);
            if (!restored || !restored->at(0).has_private_key()) {
                throw std::runtime_error(std::format("Failed {}-password PFX MAC", form));
            }
            auto lower = limits;
            --lower.mac_iteration_limit;
            auto over = certificate_loader::load_pkcs12(ctx, data, "", lower);
            auto wrong = certificate_loader::load_pkcs12(ctx, data, "wrong");
            if (over || over.error().code != errc::limit_exceeded ||
                wrong || wrong.error().code != certificate_errc::pkcs12_integrity_failed) {
                throw std::runtime_error("Unexpected PFX MAC limit or password acceptance");
            }
        }
        auto marker = certificate_loader::load_pkcs12(ctx, read(), password);
        if (!marker || !marker->at(0).has_private_key()) throw std::runtime_error("PFX machine-key marker");
        for (auto bag : {"key", "certificate"}) {
            auto multi = certificate_loader::load_pkcs12(ctx, read(), password);
            if (multi || multi.error().code != errc::limit_exceeded) {
                throw std::runtime_error(std::format("Expected multi-valued {} attribute rejection", bag));
            }
        }
        auto p384 = read();
        auto unauthenticated = certificate_loader::load_pkcs12(ctx, p384, "wrong");
        auto unsupported = certificate_loader::load_pkcs12(ctx, p384, password);
        if (unauthenticated || unauthenticated.error().code != certificate_errc::pkcs12_integrity_failed ||
            unsupported || unsupported.error().code != crypto::key_errc::unsupported_curve) {
            throw std::runtime_error("Expected authenticated PFX curve error");
        }
    }
}

static void check_signature(const provider_context& ctx, crypto::signature_scheme scheme,
    std::string_view pem, byte_view signature, const std::array<secure_buffer, 4>& keys)
{
    using namespace std::string_view_literals;
    auto message = std::as_bytes(std::span("SSC\0signatures"sv));
    auto password = scheme != crypto::signature_scheme::ecdsa_p256_sha256
        ? std::as_bytes(std::span("SSC\0password"sv)) : byte_view{};
    auto cert = certificate_loader::load(ctx, std::as_bytes(std::span(pem))).value();
    auto key = cert.public_key().value();
    if (!key.verify(scheme, message, signature).value() || key.verify(scheme, {}, signature).value()) {
        throw std::runtime_error("Unexpected verification result for .NET signature");
    }
    for (std::size_t i = 0; i < keys.size(); ++i) {
        auto input = pem_text(keys[i]);
        auto imported = i == 3 ? certificate_loader::load_encrypted_pem(ctx, pem, input, password).value()
            : i == 2 ? certificate_loader::load_combined_pem(ctx, input).value()
                     : certificate_loader::load_pem(ctx, pem, input).value();
        if (!std::ranges::equal(imported.raw_data(), cert.raw_data())) {
            throw std::runtime_error("Unexpected PEM certificate");
        }
        auto recovered = imported.get_private_key().value();
        auto denied = recovered.export_unencrypted_pkcs8();
        if (denied || denied.error().code != crypto::key_errc::key_not_exportable ||
            !key.verify(scheme, message, recovered.sign(scheme, message).value()).value()) {
            throw std::runtime_error("Unexpected .NET key import result");
        }
    }
    auto identity = [&] {
        constexpr auto allow = crypto::key_export_policy::exportable;
        auto signer = scheme != crypto::signature_scheme::ecdsa_p256_sha256
            ? crypto::private_key::generate_rsa(ctx, 2048, allow).value()
            : crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256, allow).value();
        auto spki = signer.public_key().value().export_subject_public_key_info();
        std::cout << (ctx.selected_provider() == provider::cng ? "cng" : "openssl") << ':'
            << crypto::to_hex(spki) << std::endl;
        std::string issued;
        if (!std::getline(std::cin, issued, '\0')) throw std::runtime_error("Expected a .NET-issued certificate");
        auto leaf = certificate_loader::load(ctx, std::as_bytes(std::span(issued))).value();
        auto mismatch = certificate_loader::load_pem(ctx, issued, pem_text(keys.front()));
        if (mismatch || mismatch.error().code != crypto::key_errc::key_mismatch) {
            throw std::runtime_error("Expected rejection of the issuer key for the subject");
        }
        auto attached = leaf.copy_with_private_key(signer).value();
        if (leaf.has_private_key() || !attached.has_private_key() || !std::ranges::equal(leaf.raw_data(), attached.raw_data())) {
            throw std::runtime_error("Incorrect key association");
        }
        return attached;
    }();
    auto signed_data = identity.get_private_key().value().sign(scheme, message).value();
    std::cout << crypto::to_hex(signed_data) << std::endl;
    auto wrapped = identity.get_private_key().value().export_encrypted_pkcs8(password, 12'345).value();
    std::cout << crypto::to_hex(wrapped.bytes()) << std::endl;
    auto request = certificate_request::create("CN=host.example.test, O=SSC, C=US",
        identity.get_private_key().value(), scheme).value();
    request.add_extension(basic_constraints{}, true).value();
    request.add_extension(key_usage{key_usage_flags::digital_signature}, true).value();
    request.add_extension(enhanced_key_usage{{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"}}, false).value();
    subject_alternative_name names;
    names.dns_names.emplace_back("host.example.test");
    names.ip_addresses.push_back({std::byte{127}, std::byte{}, std::byte{}, std::byte{1}});
    request.add_extension(names, false).value();
    using namespace std::chrono;
    auto self = request.create_self_signed(sys_days{year{2025}/January/1}, sys_days{year{2026}/January/1}).value();
    std::cout << crypto::to_hex(self.raw_data()) << std::endl;
    check_signed_cms(ctx, scheme, cert, self);
    check_pkcs12(ctx, scheme, cert, identity);
}

static bytes decode_hex(std::string_view hex)
{
    bytes value;
    if (hex.size() % 2) throw std::runtime_error("Invalid hex length");
    while (!hex.empty()) {
        unsigned n;
        auto [end, ec] = std::from_chars(hex.data(), hex.data() + 2, n, 16);
        if (ec != std::errc{} || end != hex.data() + 2) throw std::runtime_error("Invalid hex");
        value.push_back(static_cast<std::byte>(n));
        hex.remove_prefix(2);
    }
    return value;
}

static void check_cms(const provider_context& ctx, std::string_view pem, std::string_view other,
    std::span<const secure_buffer, 2> keys, char** messages)
{
    using namespace std::string_view_literals;
    auto data = std::as_bytes(std::span("SSC\0CMS\r\nbinary\n"sv));
    certificate_collection recipients(ctx);
    for (auto text : {other, pem}) {
        (void)recipients.add(certificate_loader::load(ctx, std::as_bytes(std::span(text))).value()).value();
    }
    auto first = certificate_loader::load_pem(ctx, pem, pem_text(keys[0])).value();
    auto second = certificate_loader::load_pem(ctx, other, pem_text(keys[1])).value();
    std::cout << (ctx.selected_provider() == provider::cng ? "cng" : "openssl") << '\n';
    for (int i = 0; i < 5; ++i) {
        auto envelope = decode_hex(messages[i]);
        byte_view expected = i == 2 ? byte_view{} : data;
        for (const auto& cert : {first, second}) {
            certificate_collection identities(ctx);
            (void)identities.add(cert).value();
            auto plain = cms::decrypt(envelope, identities);
            if (i >= 3) {
                if (plain || plain.error().code != errc::not_supported) throw std::runtime_error("Expected legacy CMS rejection");
            } else if (!std::ranges::equal(plain.value().bytes(), expected)) {
                throw std::runtime_error(".NET CMS content mismatch");
            }
        }
        if (i >= 3) continue;
        auto id = i == 1 ? cms::recipient_identifier::subject_key_identifier : cms::recipient_identifier::issuer_and_serial_number;
        auto encoded = cms::encrypt(expected, recipients, cms::encryption_profile::rsa_oaep_sha256_aes256_cbc, id).value();
        std::cout << crypto::to_hex(encoded) << '\n';
    }
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::cerr << "Usage: ssc_dotnet_probe <public-certificate> [other-certificates...] | --windows-stores\n";
        return 2;
    }
    bool stores = argc == 2 && std::string_view(argv[1]) == "--windows-stores";
    bool exchanging = std::string_view(argv[1]) == "--exchange";
    bool signatures = argc == 4 && std::string_view(argv[1]) == "--signature";
    bool envelopes = argc == 7 && std::string_view(argv[1]) == "--cms";
    std::string_view profile = signatures ? argv[2] : "";
    std::string pem, pkcs7, other;
    std::array<secure_buffer, 4> keys;
    if (signatures) {
        std::string_view hex = argv[3];
        if ((profile != "rsa" && profile != "pkcs1" && profile != "ec") ||
            hex.empty() || hex.size() % 2 || !std::getline(std::cin, pem, '\0')) {
            std::cerr << "Expected --signature rsa|pkcs1|ec HEX and a certificate on stdin\n";
            return 2;
        }
    }
    if (envelopes && (!std::getline(std::cin, pem, '\0') || !std::getline(std::cin, other, '\0'))) {
        std::cerr << "Expected two CMS recipient certificates\n";
        return 2;
    }
    if (signatures || envelopes) {
        for (auto& input : std::span(keys).first(envelopes ? 2 : keys.size())) {
            input.resize(32769);
            if (!std::cin.getline(reinterpret_cast<char*>(input.bytes().data()), 32769, '\0') ||
                std::cin.eof() || std::cin.gcount() <= 1) {
                std::cerr << "Expected a disposable .NET test key\n";
                return 2;
            }
            input.resize(static_cast<std::size_t>(std::cin.gcount() - 1));
        }
    }
    if (exchanging && (argc < 3 || !std::getline(std::cin, pem, '\0') || !std::getline(std::cin, pkcs7, '\0'))) {
        std::cerr << "Expected PEM bundle and PKCS7 PEM on standard input\n";
        return 2;
    }
    for (auto choice : {provider::cng, provider::openssl}) {
        if (!stores && !provider_context::available(choice)) continue;
        try {
            auto ctx = provider_context::create(choice).value();
            if (stores) {
                inspect_stores(ctx);
                return 0;
            }
            if (envelopes) {
                check_cms(ctx, pem, other, std::span(keys).first<2>(), argv + 2);
                continue;
            }
            if (signatures) {
                auto signature = decode_hex(argv[3]);
                auto scheme = profile == "rsa" ? crypto::signature_scheme::rsa_pss_sha256 :
                    profile == "pkcs1" ? crypto::signature_scheme::rsa_pkcs1_sha256 :
                    crypto::signature_scheme::ecdsa_p256_sha256;
                check_signature(ctx, scheme, pem, signature, keys);
                continue;
            }
            auto store = certificate_store::open_memory(ctx).value();
            for (int i = exchanging ? 2 : 1; i < argc; ++i) store.add(certificate_loader::load_file(ctx, argv[i]).value()).value();
            auto snapshot = store.certificates().value();
            inspect(snapshot);
            if (exchanging) exchange(ctx, snapshot, pem, pkcs7);
        } catch (const std::bad_expected_access<error>& failure) {
            const auto& e = failure.error();
            std::cerr << argv[1] << ": " << e.operation << " failed: " << e.code.message()
                << " (" << e.code << ", native " << e.native_code << ")\n";
            return 1;
        } catch (const std::runtime_error& failure) {
            std::cerr << failure.what() << '\n';
            return 1;
        }
    }
}
