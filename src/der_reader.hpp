#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/core.hpp>
#include <optional>
#endif

namespace ssc::asn1 {

inline unsigned octet(std::byte value) { return std::to_integer<unsigned>(value); }

struct element {
    unsigned tag;
    byte_view encoded;
    byte_view value;
};

class reader {
public:
    explicit reader(byte_view input) : rest_(input) {}
    bool empty() const { return rest_.empty(); }

    std::optional<element> take()
    {
        if (rest_.size() < 2) return {};
        auto tag = octet(rest_[0]);
        if (!tag || (tag & 31) == 31) return {};
        std::size_t offset = 2;
        std::size_t length = octet(rest_[1]);
        if (length >= 128) {
            auto count = length & 127;
            if (!count || count > sizeof(length) || count > rest_.size() - offset ||
                rest_[offset] == std::byte{}) return {};
            length = 0;
            while (count--) length = (length << 8) | octet(rest_[offset++]);
            if (length < 128) return {};
        }
        if (length > rest_.size() - offset) return {};
        element item{tag, rest_.first(offset + length), rest_.subspan(offset, length)};
        rest_ = rest_.subspan(item.encoded.size());
        return item;
    }

private:
    byte_view rest_;
};

}
