export module ssc.cms.der;
import std;
import ssc.cms.backend;
export import ssc.encoding.der;

export namespace ssc::cms::detail::der {

using namespace std::string_view_literals;

inline bool matches(const std::optional<asn1::element>& item, unsigned tag, std::string_view value)
{
    return item && item->tag == tag && std::ranges::equal(item->value, std::as_bytes(std::span(value)));
}

inline std::optional<asn1::element> single(byte_view encoded, unsigned tag)
{
    asn1::reader fields(encoded);
    auto item = fields.take();
    if (!item || item->tag != tag || !fields.empty()) return {};
    return item;
}

inline std::optional<asn1::element> content_info(byte_view encoded, std::string_view oid)
{
    auto sequence = single(encoded, 0x30);
    if (!sequence) return {};
    asn1::reader info(sequence->value);
    if (!matches(info.take(), 6, oid)) return {};
    auto wrapper = info.take();
    if (!wrapper || wrapper->tag != 0xa0 || !info.empty()) return {};
    return single(wrapper->value, 0x30);
}

inline bool null_or_absent(asn1::reader& fields)
{
    return fields.empty() || (matches(fields.take(), 5, {}) && fields.empty());
}

inline bool sha256(const std::optional<asn1::element>& item)
{
    if (!item || item->tag != 0x30) return false;
    asn1::reader algorithm(item->value);
    return matches(algorithm.take(), 6, "\x60\x86\x48\x01\x65\x03\x04\x02\x01"sv) && null_or_absent(algorithm);
}

inline bool sha256_and_mgf1(asn1::reader& fields)
{
    auto hash = fields.take();
    auto mask = fields.take();
    if (!hash || hash->tag != 0xa0 || !mask || mask->tag != 0xa1 ||
        !sha256(single(hash->value, 0x30))) return false;
    auto id = single(mask->value, 0x30);
    if (!id) return false;
    asn1::reader parameters(id->value);
    return matches(parameters.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08"sv) &&
        sha256(parameters.take()) && parameters.empty();
}

inline bool issuer_serial(byte_view encoded, byte_view& issuer, byte_view& serial)
{
    asn1::reader fields(encoded);
    auto name = fields.take();
    auto number = fields.take();
    if (!name || name->tag != 0x30 || name->encoded.size() > max_identifier ||
        !number || number->tag != 2 || number->value.empty() || number->value.size() > max_identifier ||
        number->value.front() >= std::byte{0x80} || !fields.empty()) return false;
    issuer = name->encoded;
    serial = number->value;
    return serial.size() == 1 || serial.front() != std::byte{} || serial[1] >= std::byte{0x80};
}

}
