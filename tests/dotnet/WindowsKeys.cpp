module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

certificate persisted_certificate(const crypto::private_key& key, crypto::signature_scheme scheme)
{
    using namespace std::chrono;
    auto request = certificate_request::create("CN=SSC persisted", key, scheme).value();
    return request.create_self_signed(sys_days{year{2025}/January/1}, sys_days{year{2026}/January/1}).value();
}

void check_persisted_cms(const provider_context& ctx, const certificate& identity, byte_view message)
{
    certificate_collection recipients(ctx), identities(ctx);
    (void)recipients.add(certificate_loader::load(ctx, identity.raw_data()).value()).value();
    (void)identities.add(identity).value();
    auto envelope = cms::encrypt(message, recipients, cms::encryption_profile::rsa_oaep_sha256_aes256_cbc).value();
    auto plain = cms::decrypt(envelope, identities).value();
    if (!std::ranges::equal(plain.bytes(), message)) throw std::runtime_error("Persisted RSA CMS mismatch");
}

void check_windows_keys(const provider_context& ctx, std::string_view profile)
{
    using namespace crypto;
    constexpr auto user = key_storage_location::current_user;
    const bool rsa = profile == "rsa";
    auto name = read_text("name");
    if (profile == "agreement-only" || profile == "secp256k1" || profile == "p384") {
        auto denied = private_key::open_persisted(ctx, user, name);
        auto expected = profile == "agreement-only" ? key_errc::incompatible_key : key_errc::unsupported_curve;
        if (denied || denied.error().code != expected) {
            throw std::runtime_error(std::format("Expected {} for {}", make_error_code(expected).message(), profile));
        }
        return;
    }
    auto create = [&](bool use_rsa) {
        return use_rsa ? private_key::create_persisted_rsa(ctx, user, name, 2048)
                       : private_key::create_persisted_ec(ctx, user, name, ec_curve::nist_p256);
    };
    bytes created_spki;
    if (rsa || profile == "ec") {
        auto missing = private_key::open_persisted(ctx, user, name);
        if (missing || missing.error().code != key_errc::key_not_found) throw std::runtime_error("Expected unused name");
        auto original = create(rsa).value();
        created_spki = original.public_key().value().export_subject_public_key_info();
        send("original", created_spki);
        auto duplicate = create(rsa);
        if (duplicate || duplicate.error().code != key_errc::key_already_present) {
            throw std::runtime_error("Expected duplicate container rejection");
        }
    } else if (profile != "dotnet-ecdh" && profile != "named-ecdsa" && profile != "named-ecdh" && profile != "secp256r1") {
        throw std::runtime_error("Unknown persisted profile");
    }

    // The creating wrapper is gone. Reopen by name, without any certificate properties.
    auto key = private_key::open_persisted(ctx, user, name).value();
    auto denied = key.export_encrypted_pkcs8({}, 1000);
    if (denied || denied.error().code != key_errc::key_not_exportable) throw std::runtime_error("Private export allowed");
    auto scheme = rsa ? signature_scheme::rsa_pss_sha256 : signature_scheme::ecdsa_p256_sha256;
    auto pub = key.public_key().value();
    send("spki", pub.export_subject_public_key_info());
    auto message = read_bytes("challenge");
    if (!pub.verify(scheme, message, read_bytes("signature")).value()) {
        throw std::runtime_error("Invalid .NET persisted signature");
    }
    send("signature", key.sign(scheme, message).value());

    {
        auto cert = persisted_certificate(key, scheme);
        auto leaf = certificate_loader::load(ctx, cert.raw_data()).value();
        auto attached = leaf.copy_with_private_key(key).value();
        if (rsa) check_persisted_cms(ctx, attached, message);
        if (created_spki.empty()) return;
        if (created_spki != pub.export_subject_public_key_info()) throw std::runtime_error("Unexpected test key");
        auto shared = key.delete_persisted();
        if (shared || shared.error().code != key_errc::key_in_use) throw std::runtime_error("Expected shared key rejection");
    }

    auto stale = private_key::open_persisted(ctx, user, name).value();
    key.delete_persisted().value();
    auto again = key.delete_persisted();
    if (again || again.error().code != ssc::errc::invalid_state || key.public_key() || key.sign(scheme, message)) {
        throw std::runtime_error("Deleted key wrapper still usable");
    }
    auto missing = stale.delete_persisted();
    if (missing || missing.error().code != key_errc::key_not_found) throw std::runtime_error("Expected missing key");
    for (bool same_algorithm : {true, false}) {
        send("deleted", {});
        if (read_text("absent") != name) throw std::runtime_error("Expected .NET deletion confirmation");
        auto replacement = create(same_algorithm ? rsa : !rsa).value();
        auto current = replacement.public_key().value().export_subject_public_key_info();
        send(same_algorithm ? "replacement" : "cross-algorithm", current);
        auto mismatch = stale.delete_persisted();
        if (mismatch) throw std::runtime_error("Stale key deleted the replacement");
        if (mismatch.error().code != key_errc::key_mismatch) throw std::bad_expected_access<error>(mismatch.error());
        auto reopened = private_key::open_persisted(ctx, user, name).value();
        if (current == created_spki || current != reopened.public_key().value().export_subject_public_key_info()) {
            throw std::runtime_error("Replacement key changed");
        }
        replacement.delete_persisted().value();
    }
}
