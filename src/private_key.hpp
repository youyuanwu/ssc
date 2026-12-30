#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/crypto.hpp>
#endif

namespace ssc::crypto::detail {

struct private_key_impl;
using key_ptr = std::shared_ptr<const private_key_impl>;

inline bool rsa_scheme(signature_scheme scheme)
{
    return scheme == signature_scheme::rsa_pss_sha256 || scheme == signature_scheme::rsa_pkcs1_sha256;
}

inline bool valid_scheme(signature_scheme scheme)
{
    return rsa_scheme(scheme) || scheme == signature_scheme::ecdsa_p256_sha256;
}

struct private_key_impl {
    private_key_impl(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy)
        : context(ctx), scheme(scheme), bits(bits), policy(policy) {}
    virtual ~private_key_impl() = default;
    virtual result<bytes> export_spki() const = 0;
    virtual result<secure_buffer> export_pkcs8() const = 0;
    virtual result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const = 0;
    virtual result<bytes> sign_hash(signature_scheme requested, byte_view digest) const = 0;
    virtual result<bool> matches(byte_view spki) const = 0;

    static key_ptr retain(const private_key& key) { return key.impl_; }
    static private_key wrap(const key_ptr& key) { return private_key(key); }

    result<void> check_scheme(signature_scheme requested, std::string_view operation) const
    {
        if (!valid_scheme(requested)) return std::unexpected(error{key_errc::invalid_signature_scheme, operation});
        if (rsa_scheme(requested) != rsa_scheme(scheme)) return std::unexpected(error{key_errc::incompatible_key, operation});
        return {};
    }

    provider_context context;
    signature_scheme scheme;
    unsigned bits;
    key_export_policy policy;
};

}
