export module ssc.x509.name_match;
import std;

export namespace ssc::x509::detail {

bool parse_ipv6(const char* text, std::array<std::byte, 16>& address);

enum class dns_usage { issuance, hostname };

bool valid_dns(std::string_view name, dns_usage usage)
{
    if (name.empty() || name.size() > 253) return false;
    if (usage == dns_usage::issuance && name.starts_with("*.")) name.remove_prefix(2);
    for (;;) {
        auto dot = name.find('.');
        auto label = name.substr(0, dot);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.front() == '_' ||
            label.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != label.npos) {
            return false;
        }
        if (usage == dns_usage::issuance && (label.back() == '-' || label.contains('_'))) return false;
        if (dot == name.npos) return true;
        name.remove_prefix(dot + 1);
    }
}

template<class Text>
bool equal_name(const Text& left, std::string_view right)
{
    auto fold = [](auto c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    return std::ranges::equal(left, right, std::ranges::equal_to{}, fold, fold);
}

}
