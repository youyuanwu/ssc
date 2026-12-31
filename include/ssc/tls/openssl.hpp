#pragma once

#include <ssc/tls.hpp>

struct ssl_ctx_st;

namespace ssc::tls::openssl {

class binding {
public:
    [[nodiscard]] static result<binding> prepare(const certificate_context& context, role usage);
    binding(binding&&) noexcept = default;
    binding& operator=(binding&&) noexcept = default;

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
    binding(const certificate_context& context, owner handle, crypto::key_export_policy policy)
        : context_(context), key_policy_(policy), handle_(std::move(handle)) {}
    certificate_context context_;
    crypto::key_export_policy key_policy_;
    bytes system_trust_;
    owner handle_;
};

}
