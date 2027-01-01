import std;
import ssc.x509;
import ssc.x509.backend;

namespace ssc::x509 {

static result<void> check_revocation_policy(const chain_policy& policy, provider selected)
{
    if (policy.revocation_mode != revocation_mode::no_check && policy.revocation_mode != revocation_mode::offline) {
        return std::unexpected(error{errc::invalid_argument, "chain revocation mode"});
    }
    if (policy.revocation_flag != revocation_flag::end_certificate_only &&
        policy.revocation_flag != revocation_flag::exclude_root && policy.revocation_flag != revocation_flag::entire_chain) {
        return std::unexpected(error{errc::invalid_argument, "chain revocation flag"});
    }
    if (policy.crls.size() > 128) return std::unexpected(error{errc::limit_exceeded, "chain CRLs"});
    std::size_t remaining = 64 * 1024 * 1024;
    for (const auto& list : policy.crls) {
        auto crl = detail::backend::native(list);
        if (!crl) return std::unexpected(error{errc::invalid_state, "chain CRL"});
        if (list.selected_provider() != selected) return std::unexpected(error{errc::provider_mismatch, "chain CRL"});
        if (crl->encoded.size() > remaining) return std::unexpected(error{errc::limit_exceeded, "chain CRL bytes"});
        remaining -= crl->encoded.size();
    }
    return {};
}

static result<bool> matches_authority(const authority_key_identifier& id, const certificate& issuer)
{
    if (id.key_identifier) {
        auto ski = issuer.get_extension<subject_key_identifier>();
        if (!ski) return std::unexpected(ski.error());
        // Like X509_check_akid, compare identifiers only when both are present.
        // The selected issuer must still verify the CRL signature.
        if (*ski && (*ski)->value.key_identifier != *id.key_identifier) return false;
    }
    if (id.serial_number) {
        if (!id.named_issuer) return false;
        auto serial = issuer.serial_number_bytes();
        if (!serial) return std::unexpected(serial.error());
        if (*serial != *id.serial_number) return false;
        return detail::backend::native(issuer).matches_name(true, id.named_issuer->encoded());
    }
    return id.key_identifier.has_value();
}

static result<revocation_result> check_crls(const certificate& cert, const certificate& issuer,
    std::span<const certificate_revocation_list> lists, std::chrono::sys_seconds time)
{
    using enum revocation_status;
    using failure = revocation_failure;
    auto name = detail::backend::native(cert).encoded_name(true);
    if (!name) return std::unexpected(name.error());
    const auto& signer = detail::backend::native(issuer);
    auto issued = signer.matches_name(false, *name);
    if (!issued) return std::unexpected(issued.error());
    if (!*issued) return revocation_result{unknown, failure::missing_issuer};
    if (lists.empty()) return revocation_result{unknown, failure::missing_evidence};
    auto usage = issuer.get_extension<key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage && !(*usage)->value.has(key_usage_flags::crl_sign)) {
        return revocation_result{unknown, failure::unauthorized_issuer};
    }
    auto serial = cert.serial_number_bytes();
    if (!serial) return std::unexpected(serial.error());
    revocation_result best{unknown, failure::missing_evidence};
    for (std::size_t i = 0; i < lists.size(); ++i) {
        const auto& list = lists[i];
        auto same = signer.matches_name(false, list.issuer_name().encoded());
        if (!same) return std::unexpected(same.error());
        if (!*same) continue;
        auto& authority = detail::backend::native(list)->authority;
        if (authority) {
            auto match = matches_authority(*authority, issuer);
            if (!match) return std::unexpected(match.error());
            if (!*match) {
                if (best.failure == failure::missing_evidence) best.failure = failure::wrong_issuer;
                continue;
            }
        }
        auto valid = list.verify_signature(issuer);
        if (!valid && valid.error().code != crypto::key_errc::incompatible_key) return std::unexpected(valid.error());
        if (!valid || !*valid) {
            if (!best.crl_index) best.failure = failure::invalid_signature;
            continue;
        }
        const bool newer = !best.crl_index || list.this_update() > lists[*best.crl_index].this_update();
        // .NET retains an authenticated revocation even when the list cannot
        // establish good standing. The entry date is metadata, not a filter.
        if (std::ranges::any_of(list.entries(), [&](const revoked_certificate& entry) {
            return entry.serial_number == *serial;
        })) {
            if (best.status != revoked || newer) best = {revoked, failure::none, i};
            continue;
        }
        if (best.status == revoked) continue;
        auto next = list.next_update();
        if (list.this_update() > time || !next || time >= *next) {
            if (best.status == unknown && newer) {
                auto reason = list.this_update() > time ? failure::not_yet_valid :
                    !next ? failure::missing_next_update : failure::stale;
                best = {unknown, reason, i};
            }
            continue;
        }
        if (best.status == unknown || newer) best = {good, failure::none, i};
    }
    return best;
}

static result<void> check_revocation(chain_result& path, const chain_policy& policy, std::chrono::sys_seconds time,
    bool anchored)
{
    using enum chain_status_flags;
    const auto last = path.elements.size() - 1;
    // Root scope is independent of trust. Never exempt a truncated path.
    bool has_root = anchored;
    if ((path.status & (partial_chain | untrusted_root)) == untrusted_root) {
        const auto& terminal = detail::backend::native(path.elements.back().cert);
        auto issuer = terminal.encoded_name(true);
        if (!issuer) return std::unexpected(issuer.error());
        auto self_issued = terminal.matches_name(false, *issuer);
        if (!self_issued) return std::unexpected(self_issued.error());
        has_root = *self_issued;
    }
    bool revoked_ancestor = false;
    for (std::size_t count = path.elements.size(); count > 0; --count) {
        const auto i = count - 1;
        const bool root = i == last && has_root;
        if ((root && policy.revocation_flag == revocation_flag::exclude_root) ||
            (i != 0 && policy.revocation_flag == revocation_flag::end_certificate_only)) continue;
        auto& element = path.elements[i];
        auto& outcome = element.revocation;
        if ((element.status & revoked) != none) {
            outcome.status = revocation_status::revoked;
        } else if (revoked_ancestor) {
            outcome = {revocation_status::unknown, revocation_failure::revoked_issuer};
        } else if (i == last && (path.status & partial_chain) != none) {
            outcome = {revocation_status::unknown, revocation_failure::missing_issuer};
        } else {
            const auto& issuer = i == last ? element.cert : path.elements[i + 1].cert;
            auto checked = check_crls(element.cert, issuer, policy.crls, time);
            if (!checked) return std::unexpected(checked.error());
            outcome = *checked;
        }
        if (outcome.status == revocation_status::revoked) {
            element.status = element.status | revoked;
            revoked_ancestor = true;
        } else if (outcome.status == revocation_status::unknown && !root) {
            // Unknown status on a root adds no chain error; existing trust errors remain.
            if ((path.status & (partial_chain | untrusted_root)) != none) {
                // Even without a distribution point, Crypt32 reports offline on an unanchored path.
                element.status = element.status | revocation_status_unknown | offline_revocation;
            } else {
                auto flags = detail::backend::native(element.cert).unknown_revocation_flags();
                if (!flags) return std::unexpected(flags.error());
                element.status = element.status | *flags;
            }
        }
        path.status = path.status | element.status;
    }
    return {};
}

result<void> detail::backend::check_chain_store(const certificate_collection& store, provider selected,
    certificate_collection_limits& remaining)
{
    if (!store.empty() && store.selected_provider() != selected) {
        return std::unexpected(error{errc::provider_mismatch, "chain policy"});
    }
    if (store.size() > remaining.max_certificates) {
        return std::unexpected(error{errc::limit_exceeded, "chain certificates"});
    }
    remaining.max_certificates -= store.size();
    for (const auto& cert : store) {
        const auto size = cert.raw_data().size();
        if (size > remaining.max_input_bytes) {
            return std::unexpected(error{errc::limit_exceeded, "chain certificate bytes"});
        }
        remaining.max_input_bytes -= size;
    }
    return {};
}

result<std::chrono::sys_seconds> detail::backend::check_chain_policy(const chain_policy& policy, provider selected,
    certificate_collection_limits* peer_limits)
{
    using namespace std::chrono;
    if (policy.trust_mode != chain_trust_mode::system && policy.trust_mode != chain_trust_mode::custom_root_trust) {
        return std::unexpected(error{errc::invalid_argument, "chain trust mode"});
    }
    if (policy.trust_mode == chain_trust_mode::system && !policy.custom_trust_store.empty()) {
        return std::unexpected(error{errc::invalid_argument, "custom trust store in system mode"});
    }
    if (auto status = extension_collection::check_purpose_oids(policy.application_policy); !status) {
        return std::unexpected(status.error());
    }
    if (auto status = check_revocation_policy(policy, selected); !status) {
        return std::unexpected(status.error());
    }
    const auto time = policy.verification_time.value_or(floor<seconds>(system_clock::now()));
    if (time < sys_days{year{1950}/January/1} || time >= sys_days{year{10000}/January/1}) {
        return std::unexpected(error{errc::invalid_argument, "chain verification time"});
    }

    certificate_collection_limits remaining;
    for (auto store : {&policy.custom_trust_store, &policy.extra_store}) {
        auto status = check_chain_store(*store, selected, remaining);
        if (!status) return std::unexpected(status.error());
    }
    if (peer_limits) *peer_limits = remaining;
    return time;
}

result<chain_result> chain::build(const certificate& leaf, const chain_policy& policy)
{
    if (!leaf.impl_) return std::unexpected(error{errc::invalid_state, "chain leaf"});
    auto time = detail::backend::check_chain_policy(policy, leaf.selected_provider());
    if (!time) return std::unexpected(time.error());
    return detail::backend::finish_chain(leaf.impl_->api.build_chain(leaf, policy, *time), policy, *time);
}

result<chain_result> detail::backend::finish_chain(result<chain_result> evaluated, const chain_policy& policy,
    std::chrono::sys_seconds time)
{
    if (!evaluated) return evaluated;
    for (const auto& element : evaluated->elements) {
        evaluated->status = evaluated->status | element.status;
    }
    constexpr auto anchor_errors = chain_status_flags::partial_chain | chain_status_flags::untrusted_root |
        chain_status_flags::explicit_distrust;
    bool anchored = (evaluated->status & anchor_errors) == chain_status_flags::none;
    if (policy.trust_mode == chain_trust_mode::custom_root_trust && anchored &&
        (evaluated->status == chain_status_flags::none || policy.revocation_mode == revocation_mode::offline)) {
        auto supplied = policy.custom_trust_store.contains(evaluated->elements.back().cert);
        if (!supplied) return std::unexpected(supplied.error());
        anchored = *supplied;
        if (!anchored && evaluated->status == chain_status_flags::none) {
            evaluated->status = evaluated->elements.back().status = chain_status_flags::untrusted_root;
        }
    }
    if (policy.revocation_mode == revocation_mode::offline) {
        auto status = check_revocation(*evaluated, policy, time, anchored);
        if (!status) return std::unexpected(status.error());
    }
    evaluated->trusted = evaluated->status == chain_status_flags::none;
    return evaluated;
}

}
