#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/x509.hpp>
#endif

namespace ssc::x509::der {

inline std::unexpected<error> invalid(std::string_view operation)
{
    return std::unexpected(error{certificate_errc::invalid_encoding, operation});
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
    std::optional<element> take();

private:
    byte_view rest_;
};

result<void> check(byte_view input, certificate_limits limits);

}
