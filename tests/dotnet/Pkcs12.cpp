module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_pkcs12(const provider_context& ctx, crypto::signature_scheme scheme, const certificate& issuer)
{
    auto identity = issue_leaf(ctx, scheme);
    constexpr auto password = "SSC-\xc3\xa9";
    auto received = certificate_loader::load_pkcs12(ctx, read_bytes("pfx"), password).value();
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
    auto directory = read_text("file-directory");
    std::u8string utf8(directory.size(), u8'\0');
    std::memcpy(utf8.data(), directory.data(), directory.size());
    std::filesystem::path path(utf8);
    identity.export_pkcs12_file(path / "leaf.pfx", "").value();
    identity.export_encrypted_pem_file(path / "leaf.pem", std::as_bytes(std::span(std::string_view(password))),
        100000).value();
    send("pfx", output.bytes());

    auto nested = read_bytes("limits");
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
    auto mismatch = certificate_loader::load_pkcs12(ctx, read_bytes("mismatch"), password);
    auto multiple = certificate_loader::load_pkcs12(ctx, read_bytes("multiple"), password);
    auto legacy = certificate_loader::load_pkcs12(ctx, read_bytes("legacy"), password);
    auto sha1 = certificate_loader::load_pkcs12(ctx, read_bytes("sha1-mac"), password);
    if (mismatch || mismatch.error().code != crypto::key_errc::key_mismatch ||
        multiple || multiple.error().code != errc::limit_exceeded) throw std::runtime_error("PFX identity limits");
    if (legacy || legacy.error().code != errc::not_supported || sha1 || sha1.error().code != errc::not_supported) {
        throw std::runtime_error("Expected legacy PFX rejection");
    }
    if (scheme == crypto::signature_scheme::ecdsa_p256_sha256) {
        for (auto form : {"null", "empty"}) {
            auto data = read_bytes(form);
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
        auto marker = certificate_loader::load_pkcs12(ctx, read_bytes("machine-key"), password);
        if (!marker || !marker->at(0).has_private_key()) throw std::runtime_error("PFX machine-key marker");
        for (auto bag : {"multi-key", "multi-cert"}) {
            auto multi = certificate_loader::load_pkcs12(ctx, read_bytes(bag), password);
            if (multi || multi.error().code != errc::limit_exceeded) {
                throw std::runtime_error(std::format("Expected multi-valued {} attribute rejection", bag));
            }
        }
        auto p384 = read_bytes("p384");
        auto unauthenticated = certificate_loader::load_pkcs12(ctx, p384, "wrong");
        auto unsupported = certificate_loader::load_pkcs12(ctx, p384, password);
        if (unauthenticated || unauthenticated.error().code != certificate_errc::pkcs12_integrity_failed ||
            unsupported || unsupported.error().code != crypto::key_errc::unsupported_curve) {
            throw std::runtime_error("Expected authenticated PFX curve error");
        }
    }
}
