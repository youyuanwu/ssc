import std;
import ssc.tls;
import ssc.x509.backend;

namespace ssc::tls {

result<std::vector<std::size_t>> certificate_selector::rank(const x509::certificate_collection& identities,
    const selection_policy& policy, provider selected, std::chrono::sys_seconds at)
{
    using namespace std::chrono;
    if (policy.usage != role::client && policy.usage != role::server) {
        return std::unexpected(error{errc::invalid_argument, "TLS role"});
    }
    if (at < sys_days{year{1950}/January/1} || at >= sys_days{year{10000}/January/1}) {
        return std::unexpected(error{errc::invalid_argument, "TLS selection time"});
    }
    using x509::detail::backend;
    x509::certificate_collection_limits candidates, issuers;
    auto checked = backend::check_chain_store(identities, selected, candidates);
    if (!checked) return std::unexpected(checked.error());
    checked = backend::check_chain_store(policy.additional_certificates, selected, issuers);
    if (!checked) return std::unexpected(checked.error());
    if (policy.trust) {
        checked = backend::check_chain_store(policy.trust->certificates_, selected, issuers);
        if (!checked) return std::unexpected(checked.error());
    }

    struct entry {
        std::size_t index;
        sys_seconds expires;
        bytes fingerprint;
    };
    std::vector<entry> eligible;
    for (std::size_t i = 0; i < identities.size(); ++i) {
        const auto& cert = identities.at(i);
        auto start = cert.not_before();
        if (!start) return std::unexpected(start.error());
        auto end = cert.not_after();
        if (!end) return std::unexpected(end.error());
        if (at < *start || at >= *end) continue;
        auto id = cert.fingerprint(crypto::hash_algorithm::sha256);
        if (!id) return std::unexpected(id.error());
        eligible.push_back({i, *end, std::move(id->value)});
    }
    std::ranges::stable_sort(eligible, [](const entry& a, const entry& b) {
        if (a.expires != b.expires) return a.expires > b.expires;
        return a.fingerprint < b.fingerprint;
    });
    std::vector<std::size_t> order;
    order.reserve(eligible.size());
    for (const auto& item : eligible) order.push_back(item.index);
    return order;
}

}
