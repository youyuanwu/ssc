#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/x509.hpp>
#endif

namespace ssc::x509::der {

inline std::unexpected<error> invalid(std::string_view operation)
{
    return std::unexpected(error{errc::invalid_data, operation});
}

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
    bool next_is(unsigned tag) const { return !empty() && octet(rest_.front()) == tag; }
    std::optional<element> take();
    std::optional<byte_view> take(unsigned tag);

private:
    byte_view rest_;
};

result<void> check(byte_view input, certificate_limits limits);
std::optional<byte_view> single(byte_view input, unsigned tag);
std::optional<byte_view> unsigned_integer(byte_view value);
result<std::string> read_oid(reader& input);

}
