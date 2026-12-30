#pragma once

namespace ssc::crypto::detail {

struct hash_state {
    virtual ~hash_state() = default;
    virtual result<void> update(byte_view input) = 0;
    virtual result<bytes> finish(bool reset) = 0;
};

using state_ptr = std::unique_ptr<hash_state>;

}
