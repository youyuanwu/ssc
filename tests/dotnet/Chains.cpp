module ssc.tests.dotnet;
import std;
import ssc.cms;
#ifdef TEST_OPENSSL
import ssc.tests.openssl_anchors;
#endif

using namespace ssc;
using namespace ssc::x509;

static void read_revocation(const provider_context& ctx, chain_policy& policy)
{
    auto mode = read_text("revocation-mode");
    if (mode == "Offline") policy.revocation_mode = revocation_mode::offline;
    else if (mode != "NoCheck") throw std::runtime_error("Invalid revocation mode");
    auto flag = read_text("revocation-flag");
    if (flag == "EndCertificateOnly") policy.revocation_flag = revocation_flag::end_certificate_only;
    else if (flag == "EntireChain") policy.revocation_flag = revocation_flag::entire_chain;
    else if (flag != "ExcludeRoot") throw std::runtime_error("Invalid revocation flag");
    for (;;) {
        auto der = read_bytes("crl");
        if (der.empty()) return;
        policy.crls.push_back(certificate_revocation_list::load(ctx, der).value());
    }
}

static std::string_view diagnostic(const revocation_result& result)
{
    if (result.status == revocation_status::not_checked) return "not_checked";
    if (result.status == revocation_status::good) return "good";
    if (result.status == revocation_status::revoked) return "revoked";
    using enum revocation_failure;
    switch (result.failure) {
    case missing_issuer: return "missing_issuer";
    case revoked_issuer: return "revoked_issuer";
    case unauthorized_issuer: return "unauthorized_issuer";
    case missing_evidence: return "missing_evidence";
    case wrong_issuer: return "wrong_issuer";
    case stale: return "stale";
    case not_yet_valid: return "not_yet_valid";
    case missing_next_update: return "missing_next_update";
    case invalid_signature: return "invalid_signature";
    default: throw std::runtime_error("Missing revocation diagnostic");
    }
}

void check_chains(const provider_context& ctx, bool revocation)
{
    using namespace std::chrono;
    for (;;) {
        auto time = read_text("verification-time");
        if (time.empty()) return;
        seconds::rep timestamp;
        auto [end, ec] = std::from_chars(time.data(), time.data() + time.size(), timestamp);
        if (ec != std::errc{} || end != time.data() + time.size()) throw std::runtime_error("Invalid chain time");
        chain_policy policy(ctx);
        policy.verification_time = sys_seconds{seconds{timestamp}};
        auto mode = read_text("trust-mode");
        if (mode == "CustomRootTrust" || mode == "AnchorRollover") policy.trust_mode = chain_trust_mode::custom_root_trust;
        else if (mode != "System") throw std::runtime_error("Invalid chain trust mode");
        for (;;) {
            auto oid = read_text("application-policy");
            if (oid.empty()) break;
            policy.application_policy.push_back(std::move(oid));
        }
        read_store(ctx, "root", policy.custom_trust_store);
        read_store(ctx, "extra", policy.extra_store);
        if (revocation) read_revocation(ctx, policy);
        auto target = certificate_loader::load(ctx, read_bytes("leaf")).value();
        auto path = check_error_queue(ctx, [&] { return chain::build(target, policy); }).value();
#ifdef TEST_OPENSSL
        if (mode == "AnchorRollover") {
            std::cout << "openssl-trusted=" << tests::openssl_trusts_anchor(target, policy) << std::endl;
        }
#endif
        std::cout << "trusted=" << path.trusted << "\nstatus=" << std::to_underlying(path.status)
            << "\ncount=" << path.elements.size() << std::endl;
        for (const auto& element : path.elements) {
            send("certificate", element.cert.raw_data());
            std::cout << "element-status=" << std::to_underlying(element.status) << std::endl;
            if (revocation) {
                std::cout << "revocation=" << diagnostic(element.revocation);
                if (element.revocation.crl_index) std::cout << ':' << *element.revocation.crl_index;
                std::cout << std::endl;
            }
        }
    }
}
