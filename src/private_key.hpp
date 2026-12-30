#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/crypto.hpp>
#endif

namespace ssc::crypto::detail {

struct private_key_impl {
    private_key_impl(provider_context ctx, signature_scheme scheme, unsigned bits)
        : context(ctx), scheme(scheme), bits(bits) {}
    virtual ~private_key_impl() = default;
    virtual result<bytes> export_spki() const = 0;
    virtual result<bytes> sign_hash(byte_view digest) const = 0;

    provider_context context;
    signature_scheme scheme;
    unsigned bits;
};

using key_ptr = std::unique_ptr<private_key_impl>;

}
