#pragma once

#include <ssc/x509.hpp>
#include <functional>
#include <mutex>

namespace ssc::tls {

enum class role { client, server };
namespace openssl { class binding; }
namespace schannel { class binding; }

enum class ssl_policy_errors : std::uint32_t {
    none = 0,
    remote_certificate_not_available = 1,
    remote_certificate_name_mismatch = 2,
    remote_certificate_chain_errors = 4
};

constexpr ssl_policy_errors operator|(ssl_policy_errors a, ssl_policy_errors b) noexcept
{
    return static_cast<ssl_policy_errors>(std::to_underlying(a) | std::to_underlying(b));
}

constexpr ssl_policy_errors operator&(ssl_policy_errors a, ssl_policy_errors b) noexcept
{
    return static_cast<ssl_policy_errors>(std::to_underlying(a) & std::to_underlying(b));
}

enum class validation_stage_status { not_requested, incomplete, passed, failed };

struct peer_validation_stages {
    validation_stage_status path = validation_stage_status::not_requested;
    validation_stage_status purpose = validation_stage_status::not_requested;
    validation_stage_status name = validation_stage_status::not_requested;
    validation_stage_status revocation = validation_stage_status::not_requested;
    validation_stage_status callback = validation_stage_status::not_requested;
};

struct peer_validation_result {
    bool accepted = false;
    ssl_policy_errors errors = ssl_policy_errors::none;
    std::optional<x509::certificate> certificate;
    std::optional<x509::chain_result> chain;
    peer_validation_stages stages;
    std::vector<std::size_t> matched_target_indices;
};

// Borrowed for the callback only. Both pointers are null for a known absence.
struct peer_validation_context {
    const x509::certificate* certificate;
    const x509::chain_result* chain;
    ssl_policy_errors errors;
    peer_validation_stages stages;
    std::span<const std::size_t> matched_target_indices;
};

// Replaces the default certificate decision, not validation. Inspect errors before accepting.
using remote_certificate_validation_callback = std::function<result<bool>(const peer_validation_context&)>;

struct ssl_client_authentication_options {
    std::string target_host;
    std::optional<x509::chain_policy> certificate_chain_policy;
    tls::remote_certificate_validation_callback remote_certificate_validation_callback;
    // Index 0 is target_host; alternatives start at 1 and never change the SSPI target or SNI.
    std::vector<std::string> additional_target_hosts;
};

struct ssl_server_authentication_options {
    bool client_certificate_required = false;
    std::optional<x509::chain_policy> certificate_chain_policy;
    tls::remote_certificate_validation_callback remote_certificate_validation_callback;
};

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
    bool same_material(const certificate_context& other) const;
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

template<class Binding>
class certificate_provider;

class certificate_selector {
public:
    // Prepare every usable binding. Indices refer to the original collection.
    template<class Binding>
        requires (std::same_as<Binding, openssl::binding> || std::same_as<Binding, schannel::binding>)
    [[nodiscard]] static result<selection_result<Binding>> select(
        const x509::certificate_collection& identities, const selection_policy& policy)
    {
        return select_ranked<Binding>(identities, policy, acquisition::all);
    }

private:
    friend class certificate_provider<openssl::binding>;
    friend class certificate_provider<schannel::binding>;
    enum class acquisition { all, first_usable };

    template<class Binding>
    static result<selection_result<Binding>> select_ranked(
        const x509::certificate_collection& identities, const selection_policy& policy, acquisition mode)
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
            if (mode == acquisition::first_usable) break;
        }
        return selected;
    }

    static result<std::vector<std::size_t>> rank(const x509::certificate_collection& identities,
        const selection_policy& policy, provider selected, std::chrono::sys_seconds at);
};

struct certificate_inputs {
    x509::certificate_collection identities;
    x509::certificate_collection additional_certificates;
    std::optional<certificate_trust> trust;
};

enum class refresh_status { unchanged, replaced };

template<class Binding>
struct credential_snapshot {
    x509::certificate identity;
    Binding credentials;
};

template<class Binding>
class certificate_provider {
public:
    using source = std::function<result<certificate_inputs>()>;
    using clock = std::function<std::chrono::sys_seconds()>;
    using snapshot = std::shared_ptr<const credential_snapshot<Binding>>;

    struct refresh_result {
        refresh_status status;
        snapshot active;
    };

    [[nodiscard]] static result<certificate_provider> create(source load, role usage, clock now = [] {
        return std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
    })
    {
        if (!load || !now || (usage != role::server && usage != role::client)) {
            return std::unexpected(error{errc::invalid_argument, "certificate_provider::create"});
        }
        certificate_provider provider(std::move(load), usage, std::move(now));
        auto initial = provider.refresh();
        if (!initial) return std::unexpected(initial.error());
        return provider;
    }

    // Retain the returned snapshot until the connection has released its native context.
    [[nodiscard]] result<snapshot> current() const
    {
        if (!state_) return std::unexpected(error{errc::invalid_state, "certificate_provider::current"});
        auto active = state_->read();
        if (!active) return std::unexpected(error{x509::store_errc::not_found, "no active TLS credential"});
        auto valid = check_time(active->identity, state_->now());
        if (!valid) return std::unexpected(valid.error());
        return active;
    }

    [[nodiscard]] result<refresh_status> refresh()
    {
        return refresh_with_snapshot().transform([](const refresh_result& update) { return update.status; });
    }

    // Capture this scan's generation before another refresh or withdrawal can change current().
    [[nodiscard]] result<refresh_result> refresh_with_snapshot()
    {
        if (!state_) return std::unexpected(error{errc::invalid_state, "certificate_provider::refresh"});
        // Serialize scans, but never block readers on a loader or native credential acquisition.
        std::lock_guard writer(state_->refresh_mutex);
        auto inputs = state_->load();
        if (!inputs) return std::unexpected(inputs.error());
        selection_policy policy{state_->usage, state_->now(), std::move(inputs->additional_certificates),
            std::move(inputs->trust)};
        auto selected = certificate_selector::select_ranked<Binding>(
            inputs->identities, policy, certificate_selector::acquisition::first_usable);
        if (!selected) return std::unexpected(selected.error());
        if (selected->candidates.empty()) {
            std::lock_guard lock(state_->snapshot_mutex);
            state_->errors = std::move(selected->errors);
            if (!state_->errors.empty()) return std::unexpected(state_->errors.front().reason);
            return std::unexpected(error{x509::store_errc::not_found, "no current TLS identity"});
        }
        auto& best = selected->candidates.front();
        auto previous = state_->read();
        const bool unchanged = previous && previous->credentials.same_credential(best.credentials);
        // Preparation can outlast the selected certificate's remaining lifetime.
        auto valid = check_time(best.identity, state_->now());
        snapshot next;
        if (valid && !unchanged) {
            next = std::make_shared<credential_snapshot<Binding>>(std::move(best.identity), std::move(best.credentials));
        }
        {
            std::lock_guard lock(state_->snapshot_mutex);
            state_->errors = std::move(selected->errors);
            if (!valid) return std::unexpected(valid.error());
            if (next) state_->active.swap(next);
            return refresh_result{unchanged ? refresh_status::unchanged : refresh_status::replaced, state_->active};
        }
    }

    // Only attempted candidates can fail. Acquisition stops at the first usable identity.
    [[nodiscard]] result<std::vector<selection_error>> selection_errors() const
    {
        if (!state_) return std::unexpected(error{errc::invalid_state, "certificate_provider::selection_errors"});
        std::lock_guard lock(state_->snapshot_mutex);
        return state_->errors;
    }

    [[nodiscard]] result<void> withdraw()
    {
        if (!state_) return std::unexpected(error{errc::invalid_state, "certificate_provider::withdraw"});
        std::lock_guard writer(state_->refresh_mutex);
        snapshot retired;
        {
            std::lock_guard lock(state_->snapshot_mutex);
            retired.swap(state_->active);
        }
        return {};
    }

private:
    struct state {
        state(source load, role usage, clock now) : load(std::move(load)), usage(usage), now(std::move(now)) {}
        source load;
        role usage;
        clock now;
        std::mutex refresh_mutex, snapshot_mutex;
        snapshot active;
        std::vector<selection_error> errors;

        snapshot read()
        {
            std::lock_guard lock(snapshot_mutex);
            return active;
        }
    };

    static result<void> check_time(const x509::certificate& identity, std::chrono::sys_seconds at)
    {
        auto start = identity.not_before();
        if (!start) return std::unexpected(start.error());
        auto end = identity.not_after();
        if (!end) return std::unexpected(end.error());
        if (at < *start || at >= *end) {
            return std::unexpected(error{x509::store_errc::not_found, "TLS credential outside validity period"});
        }
        return {};
    }

    certificate_provider(source load, role usage, clock now)
        : state_(std::make_unique<state>(std::move(load), usage, std::move(now))) {}
    std::unique_ptr<state> state_;
};

}
