import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;

namespace ssc::x509 {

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

}
