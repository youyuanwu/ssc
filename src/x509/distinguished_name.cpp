import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;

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

}
