module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

static void text(std::string_view key, std::string_view value)
{
    std::cout << key << '=' << crypto::to_hex(std::as_bytes(std::span(value))) << '\n';
}

std::string fingerprints(const certificate_collection& matches, bool sort)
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
    std::cout << "DER=" << crypto::to_hex(cert.raw_data()) << '\n';
    text("PEM", cert.export_pem().value());
    std::cout << "Version=" << cert.version() << '\n';
    std::cout << "SignatureAlgorithm=" << cert.signature_algorithm().value() << '\n';
    auto key = cert.public_key().value();
    std::cout << "PublicKey.Oid=" << key.algorithm() << '\n';
    std::cout << "PublicKey.EncodedKeyValue=" << crypto::to_hex(key.encoded_key_value().value()) << '\n';
    if (auto parameters = key.encoded_parameters().value()) {
        std::cout << "PublicKey.EncodedParameters=" << crypto::to_hex(*parameters) << '\n';
    }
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
    ids("Find.ShortThumbprint", collection.find_by_thumbprint(crypto::hash_algorithm::sha256, sha256.substr(0, 62)).value());
    auto legacy = cert.legacy_sha1_thumbprint().value();
    std::cout << "LegacyThumbprint=" << crypto::to_hex(legacy) << '\n';
    ids("Find.LegacyThumbprint", collection.find_by_legacy_sha1_thumbprint(legacy).value());
    ids("Find.ShortLegacyThumbprint", collection.find_by_legacy_sha1_thumbprint(byte_view(legacy).first(19)).value());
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


void check_certificates(const provider_context& ctx, std::span<char*> paths, bool exchanging)
{
    auto store = certificate_store::open_memory(ctx).value();
    for (auto path : paths) store.add(certificate_loader::load_file(ctx, path).value()).value();
    auto snapshot = store.certificates().value();
    if (!exchanging) {
        inspect(snapshot);
        return;
    }
    auto bundle = read_text("bundle");
    auto pkcs7 = read_text("pkcs7");
    inspect(snapshot);
    exchange(ctx, snapshot, bundle, pkcs7);
    std::cout << "end-fields" << std::endl;
}
