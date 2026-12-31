module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_stores(const provider_context& ctx)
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
            if (location == store_location::current_user) {
                for (;;) {
                    auto der = read_bytes("system-certificate");
                    if (der.empty()) break;
                    auto cert = certificate_loader::load(ctx, der).value();
                    auto path = chain::build(cert).value();
                    std::cout << "system-trusted=" << path.trusted << "\nsystem-status="
                        << std::to_underlying(path.status) << std::endl;
                    if (name == store_name::root && path.trusted) {
                        chain_policy policy(ctx);
                        policy.trust_mode = chain_trust_mode::custom_root_trust;
                        if (chain::build(cert, policy).value().trusted) {
                            throw std::runtime_error("Empty custom trust accepted a system root");
                        }
                    }
                }
            }
        }
    }
}
