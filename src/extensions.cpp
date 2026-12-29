#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.der;
#else
#include "der.hpp"
#include <algorithm>
#include <bit>
#endif

namespace ssc::x509 {

using der::invalid;
using der::octet;

static bool valid_utf8(byte_view input)
{
    while (!input.empty()) {
        unsigned lead = octet(input.front());
        input = input.subspan(1);
        if (lead < 128) continue;
        if (lead < 0xc2 || lead > 0xf4) return false;
        unsigned count = lead < 0xe0 ? 1 : lead < 0xf0 ? 2 : 3;
        if (input.size() < count) return false;
        auto second = octet(input.front());
        if ((lead == 0xe0 && second < 0xa0) || (lead == 0xed && second >= 0xa0) ||
            (lead == 0xf0 && second < 0x90) || (lead == 0xf4 && second >= 0x90)) return false;
        for (auto b : input.first(count)) {
            if ((octet(b) & 0xc0) != 0x80) return false;
        }
        input = input.subspan(count);
    }
    return true;
}

static bool ascii(byte_view data)
{
    return std::ranges::all_of(data, [](auto b) { return octet(b) < 128; });
}

result<distinguished_name> distinguished_name::from_der(byte_view input)
{
    auto status = der::check(input, {});
    if (!status) return std::unexpected(status.error());
    auto sequence = der::single(input, 0x30);
    if (!sequence) return invalid("X.500 name");
    distinguished_name name;
    name.encoded_.assign(input.begin(), input.end());
    der::reader sets(*sequence);
    while (!sets.empty()) {
        auto set = sets.take(0x31);
        if (!set || set->empty()) return invalid("X.500 RDN");
        auto& rdn = name.rdns_.emplace_back();
        der::reader attributes(*set);
        while (!attributes.empty()) {
            auto pair = attributes.take(0x30);
            if (!pair) return invalid("X.500 attribute");
            der::reader fields(*pair);
            auto oid = der::read_oid(fields);
            if (!oid) return std::unexpected(oid.error());
            auto item = fields.take();
            if (!item || !fields.empty()) return invalid("X.500 value");
            auto& attribute = rdn.emplace_back();
            attribute.oid = std::move(*oid);
            attribute.encoded_value.assign(item->encoded.begin(), item->encoded.end());
            if (item->tag == 0x0c || item->tag == 0x13 || item->tag == 0x16) {
                auto text = item->value;
                if (item->tag == 0x0c ? !valid_utf8(text) : !ascii(text)) return invalid("X.500 text");
                attribute.text.emplace(reinterpret_cast<const char*>(text.data()), text.size());
            }
        }
    }
    return name;
}

result<void> extension_collection::check_value(byte_view input) const
{
    return der::check(input, limits_);
}

result<void> extension_collection::decode(byte_view input, basic_constraints& value)
{
    auto sequence = der::single(input, 0x30);
    if (!sequence) return invalid("basic constraints");
    der::reader fields(*sequence);
    if (fields.next_is(0x01)) {
        auto ca = fields.take(0x01);
        if (!ca || ca->size() != 1 || octet(ca->front()) != 255) return invalid("CA flag");
        value.ca = true;
    }
    if (!fields.empty()) {
        auto integer = fields.take(0x02);
        if (!value.ca || !integer || !fields.empty()) return invalid("path length");
        auto length = der::unsigned_integer(*integer);
        if (!length) return invalid("path length");
        if (length->size() > 4) return std::unexpected(error{errc::limit_exceeded, "path length"});
        std::uint32_t count = 0;
        for (auto b : *length) count = (count << 8) | octet(b);
        value.path_length = count;
    }
    return {};
}

result<void> extension_collection::decode(byte_view input, key_usage& value)
{
    auto bits = der::single(input, 0x03);
    if (!bits || (bits->size() != 2 && bits->size() != 3)) return invalid("key usage");
    auto first = octet((*bits)[1]);
    auto last = octet(bits->back());
    if (!last || octet(bits->front()) != static_cast<unsigned>(std::countr_zero(last)) ||
        (bits->size() == 3 && last != 128)) return invalid("key usage bits");
    value.digital_signature = first & 128;
    value.content_commitment = first & 64;
    value.key_encipherment = first & 32;
    value.data_encipherment = first & 16;
    value.key_agreement = first & 8;
    value.key_cert_sign = first & 4;
    value.crl_sign = first & 2;
    value.encipher_only = first & 1;
    value.decipher_only = bits->size() == 3;
    return {};
}

result<void> extension_collection::decode(byte_view input, enhanced_key_usage& value)
{
    auto sequence = der::single(input, 0x30);
    if (!sequence || sequence->empty()) return invalid("enhanced key usage");
    der::reader purposes(*sequence);
    while (!purposes.empty()) {
        auto oid = der::read_oid(purposes);
        if (!oid) return std::unexpected(oid.error());
        value.purposes.push_back(std::move(*oid));
    }
    return {};
}

result<void> extension_collection::decode(byte_view input, subject_alternative_name& value)
{
    auto sequence = der::single(input, 0x30);
    if (!sequence || sequence->empty()) return invalid("subject alternative name");
    der::reader names(*sequence);
    while (!names.empty()) {
        auto name = names.take();
        if (!name || name->value.empty()) return invalid("GeneralName");
        auto data = name->value;
        switch (name->tag) {
        case 0x81:
        case 0x82:
        case 0x86: {
            if (!ascii(data) || std::ranges::find(data, std::byte{}) != data.end()) {
                return invalid("GeneralName text");
            }
            auto& entries = name->tag == 0x81 ? value.emails :
                name->tag == 0x82 ? value.dns_names : value.uris;
            entries.emplace_back(reinterpret_cast<const char*>(data.data()), data.size());
            break;
        }
        case 0x87:
            if (data.size() != 4 && data.size() != 16) return invalid("IP address");
            value.ip_addresses.emplace_back(data.begin(), data.end());
            break;
        case 0xa0:
        case 0xa3:
        case 0xa4:
        case 0xa5:
        case 0x88:
            value.other_names.emplace_back(name->encoded.begin(), name->encoded.end());
            break;
        default: return invalid("GeneralName tag");
        }
    }
    return {};
}

}
