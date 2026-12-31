#pragma once

#include <ssc/x509.hpp>

namespace ssc::tls {

enum class role { client, server };
namespace openssl { class binding; }
namespace schannel { class binding; }

class certificate_trust {
public:
    [[nodiscard]] static certificate_trust create_for_x509_collection(x509::certificate_collection certificates);
    [[nodiscard]] static result<certificate_trust> create_for_x509_store(const x509::certificate_store& store);

private:
    friend class certificate_context;
    friend class certificate_selector;
    friend class schannel::binding;
    explicit certificate_trust(x509::certificate_collection certificates) : certificates_(std::move(certificates)) {}
    x509::certificate_collection certificates_;
};

struct selection_policy {
    role usage = role::server;
    std::optional<std::chrono::sys_seconds> verification_time;
    x509::certificate_collection additional_certificates;
    std::optional<certificate_trust> trust;
};

class certificate_context {
public:
    // Prepares a local identity, not a trust verdict. Only offline construction is supported.
    [[nodiscard]] static result<certificate_context> create(const x509::certificate& target,
        x509::certificate_collection additional_certificates = {}, bool offline = true,
        std::optional<certificate_trust> trust = {});

    [[nodiscard]] const x509::certificate& target_certificate() const & noexcept { return target_; }
    const x509::certificate& target_certificate() const && = delete;
    [[nodiscard]] std::span<const x509::certificate> intermediate_certificates() const & noexcept { return intermediates_; }
    std::span<const x509::certificate> intermediate_certificates() const && = delete;

private:
    friend class certificate_selector;
    friend class openssl::binding;
    friend class schannel::binding;
    static result<certificate_context> build(const x509::certificate& target,
        x509::certificate_collection additional_certificates, std::optional<certificate_trust> trust,
        std::optional<role> usage, std::optional<std::chrono::sys_seconds> verification_time = {});
    explicit certificate_context(const x509::certificate& target) : target_(target) {}
    x509::certificate target_;
    std::vector<x509::certificate> intermediates_;
    std::optional<x509::certificate_collection> trust_;
    bool includes_root_ = false;
};

struct selection_error {
    std::size_t index;
    error reason;
};

template<class Binding>
struct selection_result {
    struct candidate {
        std::size_t index;
        x509::certificate identity;
        Binding credentials;
    };
    std::vector<candidate> candidates;
    std::vector<selection_error> errors;
};

class certificate_selector {
public:
    // Indices refer to the original collection. Only successfully prepared bindings are ranked.
    template<class Binding>
        requires (std::same_as<Binding, openssl::binding> || std::same_as<Binding, schannel::binding>)
    [[nodiscard]] static result<selection_result<Binding>> select(
        const x509::certificate_collection& identities, const selection_policy& policy)
    {
        constexpr auto backend = std::same_as<Binding, openssl::binding> ? provider::openssl : provider::cng;
        const auto at = policy.verification_time.value_or(
            std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()));
        auto order = rank(identities, policy, backend, at);
        if (!order) return std::unexpected(order.error());

        selection_result<Binding> selected;
        for (auto index : *order) {
            const auto& identity = identities.at(index);
            auto context = certificate_context::build(identity, policy.additional_certificates, policy.trust,
                policy.usage, at);
            if (!context) {
                selected.errors.push_back({index, context.error()});
                continue;
            }
            auto prepared = Binding::prepare(*context, policy.usage);
            if (!prepared) {
                selected.errors.push_back({index, prepared.error()});
                continue;
            }
            selected.candidates.push_back({index, identity, std::move(*prepared)});
        }
        return selected;
    }

private:
    static result<std::vector<std::size_t>> rank(const x509::certificate_collection& identities,
        const selection_policy& policy, provider selected, std::chrono::sys_seconds at);
};

}
