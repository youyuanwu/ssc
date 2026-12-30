#pragma once

namespace ssc::x509::der {

inline std::unexpected<error> invalid(std::string_view operation)
{
    return std::unexpected(error{certificate_errc::invalid_encoding, operation});
}

using asn1::octet;
using asn1::element;
using asn1::reader;

result<void> check(byte_view input, certificate_limits limits);

}
