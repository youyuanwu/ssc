import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.name_match;
import ssc.crypto.keys;

namespace ssc::x509 {

static std::unexpected<error> bad_request(std::string_view operation)
{
    return std::unexpected(error{errc::invalid_argument, operation});
}

static result<crypto::detail::key_ptr> request_signer(const crypto::private_key& signer,
    crypto::signature_scheme scheme)
{
    auto key = crypto::detail::private_key_impl::retain(signer);
    if (!key) return std::unexpected(error{errc::invalid_state, "certificate_request::create"});
    if (auto status = key->check_scheme(scheme, "certificate_request::create"); !status) {
        return std::unexpected(status.error());
    }
    return key;
}

static std::string_view trim_spaces(std::string_view value)
{
    while (value.starts_with(' ')) value.remove_prefix(1);
    while (value.ends_with(' ')) value.remove_suffix(1);
    return value;
}

// Accept single-valued RDNs in .NET display order, with doubled quotes inside quoted values.
static result<detail::subject_fields> parse_subject(std::string_view text)
{
    if (text.size() > 4096) return std::unexpected(error{errc::limit_exceeded, "subject name"});
    if (text.empty() || text.contains('\0') || text.find_first_of("\r\n") != text.npos) {
        return bad_request("subject name");
    }
    static constexpr std::pair<std::string_view, std::string_view> labels[]{
        {"CN", "2.5.4.3"}, {"O", "2.5.4.10"}, {"OU", "2.5.4.11"}, {"C", "2.5.4.6"},
        {"L", "2.5.4.7"}, {"S", "2.5.4.8"}, {"ST", "2.5.4.8"}
    };
    detail::subject_fields fields;
    for (;;) {
        auto eq = text.find('=');
        if (eq == text.npos) return bad_request("subject attribute");
        std::string label(trim_spaces(text.substr(0, eq)));
        for (auto& c : label) if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
        auto entry = std::ranges::find_if(labels, [&](auto item) { return item.first == label; });
        if (entry == std::end(labels)) return bad_request("unsupported subject attribute");
        text = trim_spaces(text.substr(eq + 1));
        std::string value;
        if (text.starts_with('"')) {
            text.remove_prefix(1);
            for (;;) {
                auto quote = text.find('"');
                if (quote == text.npos) return bad_request("unterminated subject value");
                value += text.substr(0, quote);
                text.remove_prefix(quote + 1);
                if (!text.starts_with('"')) break;
                value += '"';
                text.remove_prefix(1);
            }
            text = trim_spaces(text);
        } else {
            auto comma = text.find(',');
            value = trim_spaces(text.substr(0, comma));
            if (value.find_first_of("+;\"=<>\\") != value.npos) return bad_request("unquoted subject separator");
            text.remove_prefix(std::min(comma, text.size()));
        }
        if (value.empty() || (label == "C" && (value.size() != 2 ||
            value.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") != value.npos))) {
            return bad_request("subject value");
        }
        // Native encoders validate UTF-8. Apply the same X.520 character limits on both providers.
        auto length = std::ranges::count_if(value, [](unsigned char c) { return (c & 0xc0) != 0x80; });
        if (length > (label == "L" || label == "S" || label == "ST" ? 128 : 64)) {
            return bad_request("subject attribute length");
        }
        fields.emplace_back(entry->second, std::move(value));
        if (text.empty()) break;
        if (!text.starts_with(',')) return bad_request("subject separator");
        text.remove_prefix(1);
    }
    std::ranges::reverse(fields);
    return fields;
}

result<certificate_request> certificate_request::create(std::string_view subject,
    const crypto::private_key& signer, crypto::signature_scheme scheme)
{
    auto key = request_signer(signer, scheme);
    if (!key) return std::unexpected(key.error());
    auto fields = parse_subject(subject);
    if (!fields) return std::unexpected(fields.error());
    auto encoded = detail::backend_for((*key)->context.selected_provider()).encode_subject(*fields);
    if (!encoded) return std::unexpected(encoded.error());
    return certificate_request(std::move(*encoded), std::move(*key), scheme);
}

result<certificate_request> certificate_request::create(const distinguished_name& subject,
    const crypto::private_key& signer, crypto::signature_scheme scheme)
{
    auto key = request_signer(signer, scheme);
    if (!key) return std::unexpected(key.error());
    if (subject.rdns().empty()) return bad_request("empty subject");
    auto der = subject.encoded();
    if (der.size() > 64 * 1024) return std::unexpected(error{errc::limit_exceeded, "subject DER"});
    return certificate_request(bytes(der.begin(), der.end()), std::move(*key), scheme);
}

static result<void> check_locations(const auto& locations)
{
    if (locations.empty()) return bad_request("empty discovery extension");
    if (locations.size() > 256) return std::unexpected(error{errc::limit_exceeded, "discovery URI count"});
    std::size_t remaining = certificate_limits{}.max_der_bytes;
    for (std::string_view text : locations) {
        if (text.size() > remaining) return std::unexpected(error{errc::limit_exceeded, "discovery URI bytes"});
        remaining -= text.size();
        if (!std::ranges::all_of(text, [](unsigned char c) { return c < 128; })) return bad_request("discovery IA5String");
    }
    return {};
}

result<void> certificate_request::add_extension(request_extension value, bool critical)
{
    if (!signer_) return std::unexpected(error{errc::invalid_state, "certificate_request::add_extension"});
    for (const auto& [existing, ignored] : extensions_) {
        if (existing.index() == value.index()) {
            return std::unexpected(error{certificate_errc::duplicate_extension, "certificate_request::add_extension"});
        }
    }
    if (auto bc = std::get_if<basic_constraints>(&value)) {
        if (!bc->certificate_authority && bc->path_length) return bad_request("non-CA path length");
    } else if (auto ku = std::get_if<key_usage>(&value)) {
        using enum key_usage_flags;
        if (ku->flags == none || (std::to_underlying(ku->flags) & ~0x80ff) ||
            (!ku->has(key_agreement) && (ku->has(encipher_only) || ku->has(decipher_only)))) {
            return bad_request("key usage");
        }
        if (scheme_ == crypto::signature_scheme::ecdsa_p256_sha256) {
            if (auto status = detail::check_ec_signing_usage(*ku); !status) return status;
        }
    } else if (auto eku = std::get_if<enhanced_key_usage>(&value)) {
        if (eku->purposes.empty()) return bad_request("empty EKU");
        if (auto status = extension_collection::check_purpose_oids(eku->purposes); !status) return status;
        std::set<std::string_view> seen;
        for (const auto& oid : eku->purposes) {
            if (!seen.insert(oid).second) return bad_request("EKU OID");
        }
    } else if (auto san = std::get_if<subject_alternative_name>(&value)) {
        if (!san->other_names.empty() || !san->uris.empty() || !san->emails.empty()) {
            return std::unexpected(error{errc::not_supported, "SAN type"});
        }
        if (san->dns_names.size() + san->ip_addresses.size() > 256) {
            return std::unexpected(error{errc::limit_exceeded, "SAN count"});
        }
        if ((san->dns_names.empty() && san->ip_addresses.empty()) ||
            !std::ranges::all_of(san->dns_names, [](const auto& name) {
                return detail::valid_dns(name, detail::dns_usage::issuance);
            }) ||
            !std::ranges::all_of(san->ip_addresses, [](const bytes& ip) { return ip.size() == 4 || ip.size() == 16; })) {
            return bad_request("subject alternative name");
        }
    } else if (auto ski = std::get_if<subject_key_identifier>(&value)) {
        auto size = ski->key_identifier.size();
        if (!size || size > 64) return bad_request("subject key identifier");
    } else if (auto aia = std::get_if<authority_information_access>(&value)) {
        if (auto status = check_locations(aia->uri_entries() | std::views::values); !status) return status;
        for (const auto& [method, uri] : aia->uri_entries()) {
            if (method != aia->ocsp && method != aia->ca_issuers) {
                return std::unexpected(error{errc::not_supported, "AIA access method"});
            }
        }
    } else if (auto cdp = std::get_if<crl_distribution_points>(&value)) {
        if (auto status = check_locations(cdp->uris); !status) return status;
    }
    extensions_.emplace_back(std::move(value), critical);
    return {};
}

result<certificate> certificate_request::create_self_signed(std::chrono::sys_seconds not_before,
    std::chrono::sys_seconds not_after) const
{
    using namespace std::chrono;
    if (!signer_) return std::unexpected(error{errc::invalid_state, "create_self_signed"});
    if (not_after < not_before || not_before < sys_days{year{1950}/January/1} ||
        not_after >= sys_days{year{10000}/January/1}) return bad_request("certificate validity");
    bool ca = false;
    key_usage usage;
    for (const auto& [ext, critical] : extensions_) {
        if (auto bc = std::get_if<basic_constraints>(&ext)) ca = bc->certificate_authority;
        if (auto ku = std::get_if<key_usage>(&ext)) usage = *ku;
    }
    if (ca != usage.has(key_usage_flags::key_cert_sign)) return bad_request("CA signing usage");
    std::uint64_t serial = 0;
    do {
        auto status = random::fill(std::as_writable_bytes(std::span(&serial, 1)));
        if (!status) return std::unexpected(status.error());
    } while (!serial);
    auto signer = crypto::detail::private_key_impl::wrap(signer_);
    const auto& ctx = signer_->context;
    auto der = detail::backend_for(ctx.selected_provider()).self_sign(
        {subject_, signer, scheme_, not_before, not_after, serial, extensions_});
    if (!der) return std::unexpected(der.error());
    auto cert = certificate_loader::load(ctx, *der);
    if (!cert) return std::unexpected(cert.error());
    return cert->copy_with_private_key(signer);
}

}
