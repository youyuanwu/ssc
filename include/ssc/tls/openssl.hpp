#pragma once

#include <ssc/tls.hpp>

struct ssl_ctx_st;
struct ssl_st;

namespace ssc::tls::openssl {

class verification_context {
public:
    verification_context(verification_context&&) noexcept;
    verification_context& operator=(verification_context&&) noexcept;
    ~verification_context();

    // Borrow for handshake and I/O. Do not replace the policy or reuse for another connection.
    [[nodiscard]] ssl_st* native_handle() const & noexcept;
    ssl_st* native_handle() const && = delete;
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
    binding(binding&&) noexcept = default;
    binding& operator=(binding&&) noexcept = default;

    [[nodiscard]] result<verification_context> begin_verification(ssl_client_authentication_options options) const;
    [[nodiscard]] result<verification_context> begin_verification(ssl_server_authentication_options options) const;

    // Borrow for SSL_new only. Configure peer identity and policy on the connection.
    [[nodiscard]] ssl_ctx_st* native_handle() const & noexcept { return handle_.get(); }
    ssl_ctx_st* native_handle() const && = delete;

private:
    friend class tls::certificate_provider<binding>;
    bool same_credential(const binding& other) const;
    struct release {
        void operator()(ssl_ctx_st*) const noexcept;
    };
    using owner = std::unique_ptr<ssl_ctx_st, release>;
    result<verification_context> begin(role usage, std::vector<std::string> hosts, bool required,
        std::optional<x509::chain_policy> policy, remote_certificate_validation_callback callback) const;
    binding(const certificate_context& context, owner handle, crypto::key_export_policy policy, role usage)
        : context_(context), key_policy_(policy), usage_(usage), handle_(std::move(handle)) {}
    certificate_context context_;
    crypto::key_export_policy key_policy_;
    role usage_;
    bytes system_trust_;
    owner handle_;
};

}
