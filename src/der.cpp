#ifdef SSC_BUILD_MODULES
module ssc.x509.der;
import std;
import ssc.x509;
#else
#include "der.hpp"
#endif

namespace ssc::x509::der {

std::optional<element> reader::take()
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

static result<void> walk(reader stream, std::size_t depth, std::size_t& remaining, bool single)
{
    while (!stream.empty()) {
        if (!depth || !remaining) return std::unexpected(error{errc::limit_exceeded, "DER structure"});
        --remaining;
        auto item = stream.take();
        if (!item || (single && !stream.empty())) return invalid("DER framing");
        auto value = item->value;
        if (item->tag == 0x01 && (value.size() != 1 ||
            (value.front() != std::byte{} && octet(value.front()) != 255))) {
            return invalid("DER boolean");
        }
        if (item->tag == 0x02 && (value.empty() || (value.size() > 1 &&
            value.front() == std::byte{} && octet(value[1]) < 128))) return invalid("DER integer");
        if ((item->tag == 0x17 || item->tag == 0x18) &&
            (value.size() != (item->tag == 0x17 ? 13 : 15) || octet(value.back()) != 'Z')) {
            return invalid("DER time");
        }
        if (item->tag & 0x20) {
            auto status = walk(reader(value), depth - 1, remaining, false);
            if (!status) return status;
        }
    }
    return {};
}

result<void> check(byte_view input, certificate_limits limits)
{
    if (input.size() > limits.max_der_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "DER size"});
    }
    if (input.empty()) return invalid("empty DER");
    return walk(reader(input), limits.max_depth, limits.max_elements, true);
}

}
