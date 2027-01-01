export module ssc.tls.validation;
import std;
import ssc.tls;

namespace ssc::tls::detail {

static result<peer_validation_result> decide(peer_validation_result peer,
    const remote_certificate_validation_callback& callback)
{
    if (!callback) return peer;
    using enum validation_stage_status;
    peer.stages.callback = incomplete;
    if (peer.stages.name == incomplete) return peer;
    if (peer.chain) {
        using enum x509::chain_status_flags;
        const auto status = peer.chain->status;
        if ((status & (invalid_policy_constraints | other)) != none) return peer;
        if ((status & invalid_extension) != none) {
            // Crypt32 also sets InvalidExtension on an unsupported critical extension.
            // A separate malformed element must still prevent an override.
            bool unsupported = false;
            for (const auto& element : peer.chain->elements) {
                if ((element.status & invalid_extension) == none) continue;
                if ((element.status & has_not_supported_critical_extension) == none) return peer;
                unsupported = true;
            }
            if (!unsupported) return peer;
        }
    }
    try {
        auto accepted = callback({peer.certificate ? &*peer.certificate : nullptr,
            peer.chain ? &*peer.chain : nullptr, peer.errors, peer.stages, peer.matched_target_indices});
        if (!accepted) return std::unexpected(accepted.error());
        peer.accepted = *accepted;
        peer.stages.callback = *accepted ? passed : failed;
        return peer;
    } catch (const std::bad_alloc&) {
        return std::unexpected(error{std::make_error_code(std::errc::not_enough_memory), "TLS verification"});
    } catch (...) {
        return std::unexpected(error{errc::provider_failure, "TLS verification callback threw"});
    }
}

export result<peer_validation_result> missing_peer(bool required, const remote_certificate_validation_callback& callback)
{
    peer_validation_result peer;
    peer.errors = ssl_policy_errors::remote_certificate_not_available;
    peer.accepted = !required;
    return decide(std::move(peer), callback);
}

export result<peer_validation_result> evaluate_peer(x509::chain_result path, bool offline, bool client,
    std::optional<std::vector<std::size_t>> matches, const remote_certificate_validation_callback& callback)
{
    using enum validation_stage_status;
    using enum x509::chain_status_flags;
    peer_validation_result peer;
    auto& stages = peer.stages;
    constexpr auto revocation_errors = revoked | revocation_status_unknown | offline_revocation;
    stages.path = (path.status & (not_valid_for_usage | revocation_errors)) == path.status ? passed : failed;
    stages.purpose = (path.status & not_valid_for_usage) == none ? passed : failed;
    if (offline) stages.revocation = (path.status & revocation_errors) == none ? passed : failed;
    if (!path.trusted) peer.errors = ssl_policy_errors::remote_certificate_chain_errors;
    if (client) {
        if (!matches) {
            if (path.trusted) return std::unexpected(error{errc::provider_failure, "TLS name verification"});
            stages.name = incomplete;
        } else {
            peer.matched_target_indices = std::move(*matches);
            stages.name = peer.matched_target_indices.empty() ? failed : passed;
            if (stages.name == failed) peer.errors = peer.errors | ssl_policy_errors::remote_certificate_name_mismatch;
        }
    }
    peer.accepted = peer.errors == ssl_policy_errors::none;
    peer.certificate = path.elements.front().cert;
    peer.chain = std::move(path);
    return decide(std::move(peer), callback);
}

export std::vector<std::string> target_hosts(ssl_client_authentication_options& options)
{
    auto& hosts = options.additional_target_hosts;
    hosts.insert(hosts.begin(), std::move(options.target_host));
    return std::move(hosts);
}

}
