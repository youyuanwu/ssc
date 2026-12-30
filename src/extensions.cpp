#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;
#else
#include "der.hpp"
#include "x509_backend.hpp"
#include <bit>
#endif

namespace ssc::x509 {

static std::string attribute_label(std::string_view oid)
{
    if (oid == "2.5.4.3") return "CN";
    if (oid == "2.5.4.4") return "SN";
    if (oid == "2.5.4.42") return "G";
    if (oid == "2.5.4.6") return "C";
    if (oid == "2.5.4.7") return "L";
    if (oid == "2.5.4.8") return "S";
    if (oid == "2.5.4.9") return "STREET";
    if (oid == "2.5.4.10") return "O";
    if (oid == "2.5.4.11") return "OU";
    if (oid == "2.5.4.5") return "SERIALNUMBER";
    if (oid == "1.2.840.113549.1.9.1") return "E";
    if (oid == "0.9.2342.19200300.100.1.25") return "DC";
    return "OID." + std::string(oid);
}

std::string distinguished_name::format() const
{
    std::string text;
    for (auto it = rdns_.rbegin(); it != rdns_.rend(); ++it) {
        if (!text.empty()) text += ", ";
        bool first = true;
        for (const auto& attr : *it) {
            if (!first) text += " + ";
            first = false;
            text += attribute_label(attr.oid) + "=";
            if (!attr.text || attr.text->find('\0') != std::string::npos) {
                text += "#" + crypto::to_hex(attr.encoded_value);
                continue;
            }
            const auto& value = *attr.text;
            bool quote = value.empty() || value.front() == ' ' || value.back() == ' ' ||
                value.find_first_of(",+\"=<>;#\n\r") != std::string::npos;
            if (quote) text += '"';
            for (char c : value) {
                if (c == '"') text += '"';
                text += c;
            }
            if (quote) text += '"';
        }
    }
    return text;
}

result<distinguished_name> distinguished_name::from_der(byte_view input)
{
    auto status = der::check(input, {});
    if (!status) return std::unexpected(status.error());
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return detail::backend_for(ctx->selected_provider()).name(input);
}

result<distinguished_name> detail::certificate_impl::make_name(byte_view encoded,
    std::vector<relative_distinguished_name> rdns)
{
    // Native decoders supply the groups and OIDs. Slice the original attribute
    // values so string tags and bytes survive native Unicode conversions.
    auto sequence = der::reader(encoded).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("X.500 name");
    der::reader sets(sequence->value);
    for (auto& rdn : rdns) {
        auto set = sets.take();
        if (!set || set->tag != 0x31 || rdn.empty()) return der::invalid("X.500 RDN");
        der::reader entries(set->value);
        for (auto& attr : rdn) {
            auto entry = entries.take();
            if (!entry || entry->tag != 0x30) return der::invalid("X.500 attribute");
            der::reader fields(entry->value);
            auto oid = fields.take();
            auto value = fields.take();
            if (!oid || oid->tag != 0x06 || !value || !fields.empty()) return der::invalid("X.500 value");
            attr.encoded_value.assign(value->encoded.begin(), value->encoded.end());
        }
        if (!entries.empty()) return der::invalid("X.500 RDN");
    }
    if (!sets.empty()) return der::invalid("X.500 name");
    distinguished_name name;
    name.encoded_.assign(encoded.begin(), encoded.end());
    name.rdns_ = std::move(rdns);
    return name;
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
    return backend->alt_names(input, value);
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
