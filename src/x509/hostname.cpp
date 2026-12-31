import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.der;
import ssc.x509.name_match;

namespace ssc::x509 {

// IPAddress.TryParse accepts one to four parts, with the last filling the
// remaining bytes. Classify these before DNS so they never match a DNS SAN.
static bool parse_ipv4(std::string_view text, std::array<std::byte, 4>& address)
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

static result<bool> matches_cn_value(const der::element& cn, std::string_view host)
{
    std::string_view text(reinterpret_cast<const char*>(cn.value.data()), cn.value.size());
    switch (cn.tag) {
    case 0x12: // NumericString
        if (text.find_first_not_of("0123456789 ") != text.npos) return der::invalid("CN NumericString");
        break;
    case 0x13: // PrintableString
        if (text.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?") != text.npos) {
            return der::invalid("CN PrintableString");
        }
        break;
    case 0x16: // IA5String
        if (!std::ranges::all_of(text, [](unsigned char c) { return c < 128; })) return der::invalid("CN IA5String");
        break;
    case 0x1e: { // BMPString
        if (text.size() % 2) return der::invalid("CN BMPString");
        std::u16string bmp;
        for (std::size_t i = 0; i < cn.value.size(); i += 2) {
            auto high = der::octet(cn.value[i]);
            if (high >= 0xd8 && high <= 0xdf) return der::invalid("CN BMPString");
            bmp += static_cast<char16_t>((high << 8) | der::octet(cn.value[i + 1]));
        }
        while (bmp.ends_with(u'\0')) bmp.pop_back();
        return detail::equal_name(bmp, host);
    }
    case 0x0c: // UTF8String
    case 0x14: // T61String
        break;
    default:
        return false;
    }
    while (text.ends_with('\0')) text.remove_suffix(1);
    return detail::equal_name(text, host);
}

// Inspect the original attribute, not a display string. Crypt32 can reject
// embedded NULs before we know whether the attribute is even a CN.
static result<bool> matches_common_name(byte_view subject, std::string_view host)
{
    auto sequence = der::reader(subject).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("X.500 name");
    der::reader sets(sequence->value);
    std::optional<der::element> cn;
    while (!sets.empty()) {
        auto set = sets.take();
        if (!set || set->tag != 0x31 || set->value.empty()) return der::invalid("X.500 RDN");
        der::reader entries(set->value);
        bool first = true;
        while (!entries.empty()) {
            auto field = der::take_name_field(entries);
            if (!field) return std::unexpected(field.error());
            constexpr std::byte common_name[]{std::byte{0x55}, std::byte{0x04}, std::byte{0x03}};
            if (std::ranges::equal(field->oid, common_name)) {
                if (cn || !first || !entries.empty()) return false;
                cn = field->value;
            }
            first = false;
        }
    }
    if (!cn) return false;
    return matches_cn_value(*cn, host);
}

result<bool> certificate::matches_hostname(std::string_view hostname,
    bool allow_wildcards, bool allow_common_name) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "matches_hostname"});
    const auto invalid = std::unexpected(error{errc::invalid_argument, "matches_hostname"});
    if (hostname.empty() || hostname.size() > 254 || hostname.contains('\0')) return invalid;

    std::array<std::byte, 4> ipv4;
    std::array<std::byte, 16> ipv6;
    byte_view ip;
    std::uint32_t scope = 0;
    if (hostname.contains(':')) {
        auto text = hostname;
        if (text.starts_with('[') && text.ends_with(']')) {
            text.remove_prefix(1);
            text.remove_suffix(1);
        }
        if (auto percent = text.find('%'); percent != text.npos) {
            auto zone = text.substr(percent + 1);
            auto [end, ec] = std::from_chars(zone.data(), zone.data() + zone.size(), scope);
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
        if (!detail::parse_ipv6(std::string(text).c_str(), ipv6)) return invalid;
        ip = ipv6;
    } else if (parse_ipv4(hostname, ipv4)) {
        ip = ipv4;
    } else if (!detail::valid_dns(without_final_dot(hostname), detail::dns_usage::hostname)) {
        return invalid;
    }

    auto names = decoder();
    names.for_hostname = true;
    auto san = names.get<subject_alternative_name>(find_extension(subject_alternative_name::oid));
    if (!san) return std::unexpected(san.error());
    if (*san) {
        const auto& alternatives = (**san).value;
        if (!ip.empty() && !alternatives.ip_addresses.empty()) {
            return scope == 0 && std::ranges::any_of(alternatives.ip_addresses,
                [&](const bytes& address) { return std::ranges::equal(ip, address); });
        }
        if (ip.empty() && !alternatives.dns_names.empty()) {
            return std::ranges::any_of(alternatives.dns_names, [&](const std::string& name) {
                return matches_dns(name, without_final_dot(hostname), allow_wildcards);
            });
        }
    }

    if (!allow_common_name) return false;
    auto subject = impl_->encoded_name(false);
    if (!subject) return std::unexpected(subject.error());
    return matches_common_name(*subject, hostname);
}

}
