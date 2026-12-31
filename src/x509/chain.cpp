import std;
import ssc.x509;
import ssc.x509.backend;

namespace ssc::x509 {

result<chain_result> chain::build(const certificate& leaf, const chain_policy& policy)
{
    using namespace std::chrono;
    if (!leaf.impl_) return std::unexpected(error{errc::invalid_state, "chain leaf"});
    if (policy.trust_mode != chain_trust_mode::system && policy.trust_mode != chain_trust_mode::custom_root_trust) {
        return std::unexpected(error{errc::invalid_argument, "chain trust mode"});
    }
    if (policy.trust_mode == chain_trust_mode::system && !policy.custom_trust_store.empty()) {
        return std::unexpected(error{errc::invalid_argument, "custom trust store in system mode"});
    }
    if (auto status = extension_collection::check_purpose_oids(policy.application_policy); !status) {
        return std::unexpected(status.error());
    }
    const auto time = policy.verification_time.value_or(floor<seconds>(system_clock::now()));
    if (time < sys_days{year{1950}/January/1} || time >= sys_days{year{10000}/January/1}) {
        return std::unexpected(error{errc::invalid_argument, "chain verification time"});
    }

    certificate_collection_limits remaining;
    for (auto store : {&policy.custom_trust_store, &policy.extra_store}) {
        if (!store->empty() && store->selected_provider() != leaf.selected_provider()) {
            return std::unexpected(error{errc::provider_mismatch, "chain policy"});
        }
        if (store->size() > remaining.max_certificates) {
            return std::unexpected(error{errc::limit_exceeded, "chain certificates"});
        }
        remaining.max_certificates -= store->size();
        for (const auto& cert : *store) {
            const auto size = cert.raw_data().size();
            if (size > remaining.max_input_bytes) {
                return std::unexpected(error{errc::limit_exceeded, "chain certificate bytes"});
            }
            remaining.max_input_bytes -= size;
        }
    }
    auto evaluated = leaf.impl_->api.build_chain(leaf, policy, time);
    if (!evaluated) return evaluated;
    for (const auto& element : evaluated->elements) {
        evaluated->status = evaluated->status | element.status;
    }
    if (evaluated->status == chain_status_flags::none && policy.trust_mode == chain_trust_mode::custom_root_trust) {
        auto anchored = policy.custom_trust_store.contains(evaluated->elements.back().cert);
        if (!anchored) return std::unexpected(anchored.error());
        if (!*anchored) {
            evaluated->status = evaluated->elements.back().status = chain_status_flags::untrusted_root;
        }
    }
    evaluated->trusted = evaluated->status == chain_status_flags::none;
    return evaluated;
}

}
