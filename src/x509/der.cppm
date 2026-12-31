export module ssc.x509.der;
import std;
import ssc.x509;
export import ssc.encoding.der;

export namespace ssc::x509::der {

inline std::unexpected<error> invalid(std::string_view operation)
{
    return std::unexpected(error{certificate_errc::invalid_encoding, operation});
}

using asn1::octet;
using asn1::element;
using asn1::reader;

struct name_field {
    byte_view oid;
    element value;
};

inline result<name_field> take_name_field(reader& entries)
{
    auto entry = entries.take();
    if (!entry || entry->tag != 0x30) return invalid("X.500 attribute");
    reader fields(entry->value);
    auto oid = fields.take();
    auto value = fields.take();
    if (!oid || oid->tag != 0x06 || !value || !fields.empty()) return invalid("X.500 value");
    return name_field{oid->value, *value};
}

result<void> check(byte_view input, certificate_limits limits);

}
