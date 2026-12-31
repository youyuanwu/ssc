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
    friend class schannel::binding;
    explicit certificate_trust(x509::certificate_collection certificates) : certificates_(std::move(certificates)) {}
    x509::certificate_collection certificates_;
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
    friend class openssl::binding;
    friend class schannel::binding;
    explicit certificate_context(const x509::certificate& target) : target_(target) {}
    x509::certificate target_;
    std::vector<x509::certificate> intermediates_;
    std::optional<x509::certificate_collection> trust_;
    bool includes_root_ = false;
};

}
