#pragma once

#include <ssc/tls.hpp>

struct _SecHandle;

namespace ssc::tls::schannel {

class verification_context {
public:
    verification_context(verification_context&&) noexcept;
    verification_context& operator=(verification_context&&) noexcept;
    ~verification_context();

    // Borrow for one SSPI negotiation. The context owns both handles.
    [[nodiscard]] _SecHandle* credential_handle() const & noexcept;
    _SecHandle* credential_handle() const && = delete;
    [[nodiscard]] _SecHandle* native_handle() const & noexcept;
    _SecHandle* native_handle() const && = delete;
    [[nodiscard]] std::wstring_view target_name() const & noexcept;
    std::wstring_view target_name() const && = delete;
    // On SEC_I_INCOMPLETE_CREDENTIALS an anonymous client continues once with empty input.
    [[nodiscard]] unsigned long request_flags() const noexcept;
    [[nodiscard]] result<peer_validation_result> verify_remote_certificate() const;

private:
    friend class binding;
    struct state;
    explicit verification_context(std::unique_ptr<state> value) noexcept;
    std::unique_ptr<state> state_;
};

class binding {
public:
    [[nodiscard]] static result<binding> prepare(const certificate_context& context, role usage);
    [[nodiscard]] static result<binding> prepare_client(std::optional<certificate_trust> trust = {});
    binding(binding&&) noexcept;
    binding& operator=(binding&&) noexcept;
    ~binding();

    [[nodiscard]] result<verification_context> begin_verification(ssl_client_authentication_options options) const;
    [[nodiscard]] result<verification_context> begin_verification(ssl_server_authentication_options options) const;

    // Borrow the CredHandle for SSPI. Negotiation alone does not authenticate the peer.
    [[nodiscard]] _SecHandle* native_handle() const & noexcept;
    _SecHandle* native_handle() const && = delete;

    // Require a true result before accepting data. Clients must supply the expected server name.
    [[nodiscard]] result<bool> verify_peer(_SecHandle& connection, std::string_view expected_host = {}) const;

private:
    friend class tls::certificate_provider<binding>;
    bool same_credential(const binding& other) const;
    result<verification_context> begin(role usage, std::vector<std::string> hosts, bool required,
        std::optional<x509::chain_policy> policy, remote_certificate_validation_callback callback) const;
    struct state;
    explicit binding(std::unique_ptr<state> value) noexcept;
    std::unique_ptr<state> state_;
};

}
