import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;

namespace ssc::x509 {

authority_information_access::authority_information_access(std::vector<std::string> ocsp_uris,
    std::vector<std::string> ca_issuers_uris)
{
    entries_.reserve(ocsp_uris.size() + ca_issuers_uris.size());
    for (auto& uri : ocsp_uris) entries_.emplace_back(ocsp, std::move(uri));
    for (auto& uri : ca_issuers_uris) entries_.emplace_back(ca_issuers, std::move(uri));
}

std::vector<std::string> authority_information_access::enumerate_uris(std::string_view method_oid) const
{
    std::vector<std::string> uris;
    for (const auto& [method, uri] : entries_) {
        if (method == method_oid) uris.push_back(uri);
    }
    return uris;
}

bool extension_collection::valid_oid(std::string_view oid)
{
    if (oid.size() < 3 || oid[1] != '.' || oid[0] < '0' || oid[0] > '2') return false;
    const bool limited_second = oid[0] != '2';
    oid.remove_prefix(2);
    bool second = true;
    for (;;) {
        auto end = oid.find('.');
        auto arc = oid.substr(0, end);
        if (arc.empty() || arc.find_first_not_of("0123456789") != arc.npos ||
            (arc.size() > 1 && arc.front() == '0')) return false;
        if (second && limited_second && (arc.size() > 2 || (arc.size() == 2 && arc > "39"))) return false;
        if (end == oid.npos) return true;
        second = false;
        oid.remove_prefix(end + 1);
    }
}

result<void> extension_collection::check_purpose_oids(std::span<const std::string> purposes)
{
    if (purposes.size() > 128) return std::unexpected(error{errc::limit_exceeded, "EKU count"});
    for (const auto& oid : purposes) {
        if (oid.size() > 128 || !valid_oid(oid)) return std::unexpected(error{errc::invalid_argument, "EKU OID"});
    }
    return {};
}

result<std::optional<extension>> extension_collection::find(std::string_view oid) const
{
    if (!valid_oid(oid)) return std::unexpected(error{errc::invalid_argument, "extension OID"});
    const extension* found = nullptr;
    for (const auto& entry : entries_) {
        if (entry.oid != oid) continue;
        if (found) return std::unexpected(error{certificate_errc::duplicate_extension, "duplicate extension"});
        found = &entry;
    }
    if (!found) return std::optional<extension>{};
    return *found;
}

result<void> extension_collection::decoder::check_value(byte_view input) const
{
    return der::check(input, limits);
}

result<void> extension_collection::decoder::decode(byte_view input, basic_constraints& value) const
{
    auto status = backend->constraints(input, value);
    if (!status) return status;
    // DER omits the default FALSE flag, and only a CA can specify a path length.
    if (!value.certificate_authority && (value.path_length || input.size() != 2)) return der::invalid("basic constraints");
    return {};
}

result<void> extension_collection::decoder::decode(byte_view input, key_usage& value) const
{
    // Native decoders can silently mask bad padding or ignore unknown usage bits.
    auto last = der::octet(input.back());
    if ((input.size() != 4 && input.size() != 5) || !last ||
        der::octet(input[2]) != static_cast<unsigned>(std::countr_zero(last)) ||
        (input.size() == 5 && last != 128)) return der::invalid("key usage bits");
    return backend->usage(input, value);
}

result<void> extension_collection::decoder::decode(byte_view input, enhanced_key_usage& value) const
{
    auto status = backend->purposes(input, value);
    if (!status) return status;
    if (value.purposes.empty()) return der::invalid("enhanced key usage");
    return {};
}

result<void> extension_collection::decoder::decode(byte_view input, subject_alternative_name& value) const
{
    auto status = backend->alt_names(input, value);
    if (!status || for_hostname) return status;
    if (value.dns_names.empty() && value.ip_addresses.empty() && value.uris.empty() &&
        value.emails.empty() && value.other_names.empty()) return der::invalid("subject alternative name");
    auto invalid = [](const auto& name) { return name.empty() || name.contains('\0'); };
    if (std::ranges::any_of(value.dns_names, invalid) || std::ranges::any_of(value.uris, invalid) ||
        std::ranges::any_of(value.emails, invalid)) {
        return der::invalid("GeneralName text");
    }
    return {};
}

result<void> extension_collection::decoder::decode(byte_view input, subject_key_identifier& value) const
{
    auto status = backend->subject_id(input, value);
    if (!status) return status;
    if (value.key_identifier.empty()) return der::invalid("subject key identifier");
    return {};
}

result<void> extension_collection::decoder::decode(byte_view input, authority_key_identifier& value) const
{
    auto status = backend->authority_id(input, value);
    if (!status) return status;
    // Keep the original context tag and serial sign padding, as in .NET RawIssuer and SerialNumber.
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("authority key identifier");
    der::reader fields(sequence->value);
    bool saw_key = false;
    while (!fields.empty()) {
        auto field = fields.take();
        if (!field || field->value.empty()) return der::invalid("authority key identifier");
        if (field->tag == 0x80 && !saw_key && !value.raw_issuer && !value.serial_number) {
            saw_key = true;
        } else if (field->tag == 0xa1 && !value.raw_issuer && !value.serial_number) {
            value.raw_issuer.emplace(field->encoded.begin(), field->encoded.end());
        } else if (field->tag == 0x82 && !value.serial_number) {
            value.serial_number.emplace(field->value.begin(), field->value.end());
        } else {
            return der::invalid("authority key identifier");
        }
    }
    if (saw_key != value.key_identifier.has_value() || value.raw_issuer.has_value() != value.serial_number.has_value()) {
        return der::invalid("authority issuer and serial");
    }
    return {};
}

// Crypt32 can return an empty method for a valid UUID-sized arc. Match
// AsnReader's 64 arcs and 128 bits per encoded subidentifier on both providers.
static bool discovery_oid(byte_view input, std::string* text = nullptr)
{
    if (!der::valid_oid(input)) return false;
    unsigned count = 0;
    while (!input.empty()) {
        auto end = std::ranges::find_if(input, [](std::byte b) { return der::octet(b) < 128; });
        auto arc = input.first(end - input.begin() + 1);
        input = input.subspan(arc.size());
        if (++count > 63 || arc.size() > 19 || (arc.size() == 19 && der::octet(arc.front()) > 0x83)) return false;
        if (!text) continue;

        // Accumulate base-128 digits in decimal groups without relying on a
        // compiler-specific 128-bit integer.
        constexpr unsigned base = 1'000'000'000;
        std::array<unsigned, 5> groups{};
        std::size_t used = 1;
        for (auto b : arc) {
            std::uint64_t carry = der::octet(b) & 127;
            for (std::size_t i = 0; i < used; ++i) {
                carry += std::uint64_t{groups[i]} * 128;
                groups[i] = static_cast<unsigned>(carry % base);
                carry /= base;
            }
            if (carry) groups[used++] = static_cast<unsigned>(carry);
        }
        if (count == 1) {
            // The first subidentifier combines the first two arcs as 40*x+y.
            unsigned first = used > 1 ? 2u : std::min(2u, groups[0] / 40);
            text->push_back(static_cast<char>('0' + first));
            unsigned borrow = 40 * first;
            for (std::size_t i = 0; borrow; ++i) {
                auto digit = groups[i];
                groups[i] = (base + digit - borrow) % base;
                borrow = digit < borrow;
            }
            if (used > 1 && !groups[used - 1]) --used;
        }
        text->push_back('.');
        *text += std::to_string(groups[--used]);
        while (used) *text += std::format("{:09}", groups[--used]);
    }
    return true;
}

static bool directory_string(const detail::backend& api, byte_view encoded)
{
    der::reader fields(encoded);
    auto item = fields.take();
    if (!item || !fields.empty()) return false;
    auto data = item->value;
    std::string_view text(reinterpret_cast<const char*>(data.data()), data.size());
    switch (item->tag) {
    case 0x0c: return api.valid_utf8(text);
    case 0x13: return der::printable_string(text);
    case 0x14: // TeletexString
    case 0x1c: // UniversalString is opaque in .NET.
        return true;
    case 0x1e: // BMPString contains UCS-2 code units, not surrogate pairs.
        if (data.size() % 2) return false;
        for (std::size_t i = 0; i < data.size(); i += 2) {
            if ((der::octet(data[i]) & 0xf8) == 0xd8) return false;
        }
        return true;
    default: return false;
    }
}

// GeneralNameAsn decodes every choice before filtering for URIs. In
// particular, an IP is an OCTET STRING here, not a SAN to match against.
static bool discovery_name(const detail::backend& api, const der::element& name)
{
    der::reader fields(name.value);
    switch (name.tag) {
    case 0xa0: { // otherName
        auto oid = fields.take();
        auto value = fields.take();
        if (!oid || oid->tag != 0x06 || !discovery_oid(oid->value) ||
            !value || value->tag != 0xa0 || !fields.empty()) return false;
        der::reader inner(value->value);
        return inner.take() && inner.empty();
    }
    case 0x81: // rfc822Name
    case 0x82: // dNSName
    case 0x86: // uniformResourceIdentifier
        return std::ranges::all_of(name.value, [](std::byte b) { return der::octet(b) < 128; });
    case 0x83:
    case 0xa3: // x400Address: implicitly tagged ANY
    case 0x87: // iPAddress
        return true;
    case 0xa4: // directoryName: explicitly tagged ANY
        return fields.take() && fields.empty();
    case 0xa5: { // ediPartyName
        auto party = fields.take();
        if (party && party->tag == 0xa0) {
            if (!directory_string(api, party->value)) return false;
            party = fields.take();
        }
        return party && party->tag == 0xa1 && fields.empty() && directory_string(api, party->value);
    }
    case 0x88: return discovery_oid(name.value);
    default: return false;
    }
}

result<void> extension_collection::decoder::decode(byte_view input, authority_information_access& value) const
{
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("authority information access");
    der::reader descriptions(sequence->value);
    while (!descriptions.empty()) {
        auto item = descriptions.take();
        if (!item || item->tag != 0x30) return der::invalid("access description");
        der::reader fields(item->value);
        auto oid = fields.take();
        auto name = fields.take();
        if (!oid || oid->tag != 0x06 || !name || !fields.empty() || !discovery_name(*backend, *name)) {
            return der::invalid("access description");
        }
        std::string method;
        if (!discovery_oid(oid->value, name->tag == 0x86 ? &method : nullptr)) {
            return der::invalid("access method");
        }
        if (name->tag == 0x86) {
            value.entries_.emplace_back(std::move(method),
                std::string(reinterpret_cast<const char*>(name->value.data()), name->value.size()));
        }
    }
    return {};
}

result<void> extension_collection::decoder::decode(byte_view input, crl_distribution_points& value) const
{
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("CRL distribution points");
    auto read_names = [&](const der::element& field, bool full_name) -> result<void> {
        der::reader names(field.value);
        while (!names.empty()) {
            auto name = names.take();
            if (!name || !discovery_name(*backend, *name)) return der::invalid("distribution point GeneralName");
            if (full_name && name->tag == 0x86) {
                value.uris.emplace_back(reinterpret_cast<const char*>(name->value.data()), name->value.size());
            }
        }
        return {};
    };
    der::reader points(sequence->value);
    while (!points.empty()) {
        auto point = points.take();
        if (!point || point->tag != 0x30) return der::invalid("distribution point");
        der::reader fields(point->value);
        auto field = fields.take();
        if (field && field->tag == 0xa0) {
            der::reader choice(field->value);
            auto name = choice.take();
            if (!name || !choice.empty()) return der::invalid("distribution point name");
            if (name->tag == 0xa0) {
                if (auto status = read_names(*name, true); !status) return status;
            } else if (name->tag != 0xa1) {
                return der::invalid("distribution point name");
            }
            field = fields.take();
        }
        if (field && field->tag == 0x81) {
            auto bits = field->value;
            // .NET reads ReasonFlags as a DER named bit list backed by Int32.
            if (bits.empty() || bits.size() > 5 || der::octet(bits.front()) > 7 ||
                (bits.size() == 1 ? bits.front() != std::byte{} :
                    der::octet(bits.front()) != static_cast<unsigned>(std::countr_zero(der::octet(bits.back()))))) {
                return der::invalid("distribution point reasons");
            }
            field = fields.take();
        }
        if (field) {
            if (field->tag != 0xa2 || !fields.empty()) return der::invalid("distribution point fields");
            if (auto status = read_names(*field, false); !status) return status;
        }
    }
    return {};
}

}
