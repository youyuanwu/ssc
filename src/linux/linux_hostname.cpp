module;
#include <arpa/inet.h>

module ssc.x509.name_match;
import std;

namespace ssc::x509::detail {

bool parse_ipv6(const char* text, std::array<std::byte, 16>& address)
{
    return inet_pton(AF_INET6, text, address.data()) == 1;
}

}
