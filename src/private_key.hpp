#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/crypto.hpp>
#endif

namespace ssc::crypto::detail {

struct private_key_impl;
using key_ptr = std::shared_ptr<const private_key_impl>;

struct private_key_impl {
    private_key_impl(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy)
        : context(ctx), scheme(scheme), bits(bits), policy(policy) {}
    virtual ~private_key_impl() = default;
    virtual result<bytes> export_spki() const = 0;
    virtual result<secure_buffer> export_pkcs8() const = 0;
    virtual result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const = 0;
    virtual result<bytes> sign_hash(byte_view digest) const = 0;
    virtual result<bool> matches(byte_view spki) const = 0;

    static key_ptr retain(const private_key& key) { return key.impl_; }
    static private_key wrap(const key_ptr& key) { return private_key(key); }

    provider_context context;
    signature_scheme scheme;
    unsigned bits;
    key_export_policy policy;
};

}
