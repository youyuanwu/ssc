#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/crypto.hpp>
#include <utility>
#endif

namespace ssc::crypto::detail {

struct public_key_impl {
    public_key_impl(provider_context ctx, std::string oid, byte_view spki)
        : context(ctx), algorithm(std::move(oid)), spki(spki) {}
    virtual ~public_key_impl() = default;
    virtual result<unsigned> key_size() const = 0;
    virtual result<std::string> encode_pem() const = 0;

    static public_key wrap(std::shared_ptr<const public_key_impl> impl)
    {
        return public_key(std::move(impl));
    }

    provider_context context;
    std::string algorithm;
    byte_view spki; // Backed by the native owner retained by the derived class.
};

}
