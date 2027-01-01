import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.der;
import ssc.x509.name_match;

namespace ssc::x509 {

// IPAddress.TryParse accepts one to four parts, with the last filling the
// remaining bytes. Classify these before DNS so they never match a DNS SAN.
static bool parse_ipv4(std::string_view text, std::span<std::byte, 4> address)
{
    for (std::size_t i = 0; i < address.size(); ++i) {
        auto dot = text.find('.');
        auto part = text.substr(0, dot);
        int base = 10;
        if (part.starts_with("0x") || part.starts_with("0X")) {
            part.remove_prefix(2);
            base = 16;
        } else if (part.starts_with('0')) {
            base = 8;
        }
        if (part.empty()) return false;
        std::uint32_t value;
        auto [end, ec] = std::from_chars(part.data(), part.data() + part.size(), value, base);
        if (ec != std::errc{} || end != part.data() + part.size()) return false;
        if (dot == text.npos) {
            for (auto j = address.size(); j > i; --j) {
                address[j - 1] = static_cast<std::byte>(value & 0xff);
                value >>= 8;
            }
            return value == 0;
        }
        if (value > 255) return false;
        address[i] = static_cast<std::byte>(value);
        text.remove_prefix(dot + 1);
    }
    return false;
}

static std::string_view without_final_dot(std::string_view name)
{
    if (name.ends_with('.')) name.remove_suffix(1);
    return name;
}

static bool matches_dns(std::string_view name, std::string_view host, bool allow_wildcards)
{
    name = without_final_dot(name);
    if (allow_wildcards && name.starts_with("*.") && name.size() > 2) {
        auto dot = host.find('.');
        return dot != host.npos && detail::equal_name(name.substr(2), host.substr(dot + 1));
    }
    return detail::equal_name(name, host);
}

// Native string converters accept more types and alphabets than .NET's
// GetSingleElementValue. Check the original type and bytes before conversion.
result<bool> detail::certificate_impl::check_hostname_cn(unsigned tag, std::string_view text)
{
    switch (tag) {
    case 0x12: // NumericString
        if (text.find_first_not_of("0123456789 ") != text.npos) return der::invalid("CN NumericString");
        break;
    case 0x13: // PrintableString
        if (!der::printable_string(text)) return der::invalid("CN PrintableString");
        break;
    case 0x16: // IA5String
        if (!std::ranges::all_of(text, [](unsigned char c) { return c < 128; })) return der::invalid("CN IA5String");
        break;
    case 0x1e: // BMPString
    case 0x0c: // UTF8String
    case 0x14: // T61String
        break;
    default:
        return false;
    }
    return true;
}

result<detail::backend::parsed_host> detail::backend::parse_host(std::string_view hostname)
{
    const auto invalid = std::unexpected(error{errc::invalid_argument, "matches_hostname"});
    if (hostname.empty() || hostname.size() > 254 || hostname.contains('\0')) return invalid;

    parsed_host host;
    if (hostname.contains(':')) {
        auto text = hostname;
        if (text.starts_with('[') && text.ends_with(']')) {
            text.remove_prefix(1);
            text.remove_suffix(1);
        }
        if (auto percent = text.find('%'); percent != text.npos) {
            auto zone = text.substr(percent + 1);
            auto [end, ec] = std::from_chars(zone.data(), zone.data() + zone.size(), host.scope);
            if (ec != std::errc{} || end != zone.data() + zone.size()) return invalid;
            text = text.substr(0, percent);
        }
        // Winsock accepts zero-padded IPv4 octets in IPv6; .NET and Linux do not.
        if (text.contains('.')) {
            auto tail = text.substr(text.rfind(':') + 1);
            for (auto part : tail | std::views::split('.')) {
                if (part.size() > 1 && part.front() == '0') return invalid;
            }
        }
        if (!detail::parse_ipv6(std::string(text).c_str(), host.address)) return invalid;
        host.size = 16;
    } else if (parse_ipv4(hostname, std::span(host.address).first<4>())) {
        host.size = 4;
    } else if (!detail::valid_dns(without_final_dot(hostname), detail::dns_usage::hostname)) {
        return invalid;
    }

    return host;
}

result<detail::backend::parsed_host> detail::backend::normalize_tls_host(std::string_view& hostname)
{
    // SslStream removes trailing dots before validating or classifying the target.
    while (hostname.ends_with('.')) hostname.remove_suffix(1);
    auto parsed = parse_host(hostname);
    if (!parsed || parsed->scope) return std::unexpected(error{errc::invalid_argument, "TLS target host"});
    return parsed;
}

result<bool> certificate::matches_hostname(std::string_view hostname,
    bool allow_wildcards, bool allow_common_name) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "matches_hostname"});
    auto host = detail::backend::parse_host(hostname);
    if (!host) return std::unexpected(host.error());
    auto ip = std::span(host->address).first(host->size);
    auto names = decoder();
    names.for_hostname = true;
    auto san = names.get<subject_alternative_name>(find_extension(subject_alternative_name::oid));
    if (!san) return std::unexpected(san.error());
    if (*san) {
        const auto& alternatives = (**san).value;
        if (!ip.empty() && !alternatives.ip_addresses.empty()) {
            return host->scope == 0 && std::ranges::any_of(alternatives.ip_addresses,
                [&](const bytes& address) { return std::ranges::equal(ip, address); });
        }
        if (ip.empty() && !alternatives.dns_names.empty()) {
            return std::ranges::any_of(alternatives.dns_names, [&](const std::string& name) {
                return matches_dns(name, without_final_dot(hostname), allow_wildcards);
            });
        }
    }

    if (!allow_common_name) return false;
    auto cn = impl_->hostname_common_name();
    if (!cn) return std::unexpected(cn.error());
    while (cn->ends_with('\0')) cn->pop_back();
    return detail::equal_name(*cn, hostname);
}

}
