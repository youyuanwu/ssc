import std;
import ssc.cms;
import ssc.tests.dotnet;

using namespace ssc;
using namespace ssc::x509;

static crypto::signature_scheme signature_scheme(std::string_view profile)
{
    using enum crypto::signature_scheme;
    if (profile == "rsa") return rsa_pss_sha256;
    if (profile == "pkcs1") return rsa_pkcs1_sha256;
    if (profile == "ec") return ecdsa_p256_sha256;
    throw std::runtime_error("Expected rsa, pkcs1 or ec profile");
}

static void run(const provider_context& ctx, std::string_view suite, std::span<char*> args)
{
    if (suite == "--windows-stores" && args.empty()) return check_stores(ctx);
    if (suite == "--windows-keys" && args.size() == 1) return check_windows_keys(ctx, args.front());
#ifdef TEST_CNG
    if (suite == "--windows-identities" && args.size() == 1) return check_windows_identities(ctx, args.front());
#endif
    if (suite == "--enveloped" && args.empty()) return check_enveloped(ctx);
    if (suite == "--chains" && args.empty()) return check_chains(ctx);
    if (suite == "--revocation" && args.empty()) return check_chains(ctx, true);
    if (suite == "--hostnames" && args.empty()) return check_hostnames(ctx);
    if (suite == "--crls" && args.empty()) return check_crls(ctx);
    if (suite == "--discovery" && args.empty()) return check_discovery(ctx);
    if (suite == "--tls" && args.empty()) return check_tls(ctx);
#ifdef TEST_WINDOWS_TLS
    if (suite == "--windows-tls" && args.empty()) return check_windows_tls(ctx);
#endif
    if (suite == "--certificates" && !args.empty()) return check_certificates(ctx, args, true);
    if (args.size() != 1 || (suite != "--signatures" && suite != "--signed" && suite != "--pkcs12")) {
        throw std::runtime_error("Unknown suite or invalid suite arguments");
    }
    auto scheme = signature_scheme(args.front());
    auto pem = read_text("issuer");
    if (suite == "--signatures") return check_signatures(ctx, scheme, pem);
    auto issuer = certificate_loader::load(ctx, std::as_bytes(std::span(pem))).value();
    if (suite == "--signed") return check_signed(ctx, scheme, issuer);
    check_pkcs12(ctx, scheme, issuer);
}

int main(int argc, char** argv)
{
    if (argc < 2) {
        std::cerr << "Usage: ssc_dotnet_probe <public-certificate> [other-certificates...] | --<suite> [args...]\n";
        return 2;
    }
    std::string_view suite = argv[1];
#ifndef TEST_WINDOWS_TLS
    if (suite == "--windows-tls") {
        std::cerr << "--windows-tls requires both the Schannel and OpenSSL TLS bindings\n";
        return 2;
    }
#endif
    auto args = std::span(argv, argc).subspan(1);
    const bool windows_only = suite == "--windows-stores" || suite == "--windows-keys" || suite == "--windows-identities";
    for (auto choice : {provider::cng, provider::openssl}) {
        if (windows_only ? choice != provider::cng : !provider_context::available(choice)) continue;
        auto provider_name = choice == provider::cng ? "cng" : "openssl";
        try {
            auto ctx = provider_context::create(choice).value();
            std::cout << "provider=" << provider_name << std::endl;
            if (!suite.starts_with("--")) {
                check_certificates(ctx, args, false);
                continue;
            }
            run(ctx, suite, args.subspan(1));
            std::cout << "done" << std::endl;
        } catch (const std::bad_expected_access<error>& failure) {
            const auto& e = failure.error();
            std::cerr << suite << " (" << provider_name << "): " << e.operation << " failed: " << e.code.message()
                << " (" << e.code << ", native " << e.native_code << ")\n";
            return 1;
        } catch (const std::runtime_error& failure) {
            std::cerr << suite << " (" << provider_name << "): " << failure.what() << '\n';
            return 1;
        }
    }
}
