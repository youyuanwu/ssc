module;
#ifdef TEST_OPENSSL
#include <openssl/err.h>
#endif

module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_chains(const provider_context& ctx)
{
    using namespace std::chrono;
    auto read_store = [&](std::string_view field, certificate_collection& store) {
        for (;;) {
            auto der = read_bytes(field);
            if (der.empty()) break;
            (void)store.add(certificate_loader::load(ctx, der).value()).value();
        }
    };
    for (;;) {
        auto time = read_text("verification-time");
        if (time.empty()) return;
        seconds::rep timestamp;
        auto [end, ec] = std::from_chars(time.data(), time.data() + time.size(), timestamp);
        if (ec != std::errc{} || end != time.data() + time.size()) throw std::runtime_error("Invalid chain time");
        chain_policy policy(ctx);
        policy.verification_time = sys_seconds{seconds{timestamp}};
        auto mode = read_text("trust-mode");
        if (mode == "CustomRootTrust") policy.trust_mode = chain_trust_mode::custom_root_trust;
        else if (mode != "System") throw std::runtime_error("Invalid chain trust mode");
        for (;;) {
            auto oid = read_text("application-policy");
            if (oid.empty()) break;
            policy.application_policy.push_back(std::move(oid));
        }
        read_store("root", policy.custom_trust_store);
        read_store("extra", policy.extra_store);
        auto target = certificate_loader::load(ctx, read_bytes("leaf")).value();
#ifdef TEST_OPENSSL
        if (ctx.selected_provider() == provider::openssl) ERR_raise(ERR_LIB_USER, 42);
#endif
        auto path = chain::build(target, policy).value();
#ifdef TEST_OPENSSL
        if (ctx.selected_provider() == provider::openssl) {
            auto saved = ERR_get_error();
            if (ERR_GET_LIB(saved) != ERR_LIB_USER || ERR_GET_REASON(saved) != 42 || ERR_peek_error() != 0) {
                throw std::runtime_error("Chain validation changed the caller's OpenSSL error queue");
            }
        }
#endif
        std::cout << "trusted=" << path.trusted << "\nstatus=" << std::to_underlying(path.status)
            << "\ncount=" << path.elements.size() << std::endl;
        for (const auto& element : path.elements) {
            send("certificate", element.cert.raw_data());
            std::cout << "element-status=" << std::to_underlying(element.status) << std::endl;
        }
    }
}
