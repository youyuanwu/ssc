#pragma once

#include <ssc/tls.hpp>

struct _SecHandle;

namespace ssc::tls::schannel {

class binding {
public:
    [[nodiscard]] static result<binding> prepare(const certificate_context& context, role usage);
    [[nodiscard]] static result<binding> prepare_client(std::optional<certificate_trust> trust = {});
    binding(binding&&) noexcept;
    binding& operator=(binding&&) noexcept;
    ~binding();

    // Borrow the CredHandle for SSPI. Negotiation alone does not authenticate the peer.
    [[nodiscard]] _SecHandle* native_handle() const & noexcept;
    _SecHandle* native_handle() const && = delete;

    // Require a true result before accepting data. Clients must supply the expected server name.
    [[nodiscard]] result<bool> verify_peer(_SecHandle& connection, std::string_view expected_host = {}) const;

private:
    friend class tls::certificate_provider<binding>;
    bool same_credential(const binding& other) const;
    struct state;
    explicit binding(std::unique_ptr<state> value) noexcept;
    std::unique_ptr<state> state_;
};

}
