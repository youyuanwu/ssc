#pragma once

#include <ssc/crypto.hpp>

namespace ssc::crypto::detail {

struct hash_state {
    virtual ~hash_state() = default;
    virtual result<void> update(byte_view input) = 0;
    virtual result<bytes> finish() = 0;
};

using state_ptr = std::unique_ptr<hash_state>;

}
