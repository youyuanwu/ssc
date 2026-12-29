#ifdef SSC_BUILD_MODULES
module ssc.x509.der;
import std;
import ssc.x509;
#else
#include "der.hpp"
#include <limits>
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

std::optional<byte_view> reader::take(unsigned tag)
{
    if (!next_is(tag)) return {};
    auto item = take();
    if (!item) return {};
    return item->value;
}

std::optional<byte_view> single(byte_view input, unsigned tag)
{
    reader stream(input);
    auto value = stream.take(tag);
    if (!stream.empty()) return {};
    return value;
}

std::optional<byte_view> unsigned_integer(byte_view value)
{
    if (value.empty() || octet(value.front()) >= 128) return {};
    if (value.size() > 1 && value.front() == std::byte{}) {
        if (octet(value[1]) < 128) return {};
        value = value.subspan(1);
    }
    return value;
}

static result<void> walk(reader stream, std::size_t depth, std::size_t& remaining)
{
    while (!stream.empty()) {
        if (!depth || !remaining) return std::unexpected(error{errc::limit_exceeded, "DER structure"});
        --remaining;
        auto item = stream.take();
        if (!item) return invalid("DER framing");
        if (item->tag & 0x20) {
            auto status = walk(reader(item->value), depth - 1, remaining);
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
    return walk(reader(input), limits.max_depth, limits.max_elements);
}

result<std::string> read_oid(reader& input)
{
    auto value = input.take(0x06);
    if (!value || value->empty()) return invalid("OID");
    std::string oid;
    std::uint64_t arc = 0;
    bool continuation = false;
    for (auto b : *value) {
        auto n = octet(b);
        if (!continuation && n == 128) return invalid("OID");
        if (arc > (std::numeric_limits<std::uint64_t>::max() >> 7)) {
            return std::unexpected(error{errc::limit_exceeded, "OID arc"});
        }
        arc = (arc << 7) | (n & 127);
        continuation = n >= 128;
        if (continuation) continue;
        if (oid.empty()) {
            unsigned first = arc < 40 ? 0 : arc < 80 ? 1 : 2;
            oid = std::to_string(first);
            arc -= first * 40;
        }
        oid += '.';
        oid += std::to_string(arc);
        arc = 0;
    }
    if (continuation) return invalid("OID");
    return oid;
}

}
