module ssc.x509.backend:openssl_extensions;
import std;
import ssc.native.openssl;
import ssc.x509.der;
import :types;
import :openssl_names;

using namespace ssc::native::openssl;

namespace ssc::x509::detail::openssl {

result<void> constraints(byte_view input, basic_constraints& value)
{
    auto bc = decode<d2i_BASIC_CONSTRAINTS, BASIC_CONSTRAINTS_free>(input);
    if (!bc) return failure("d2i_BASIC_CONSTRAINTS");
    value.certificate_authority = bc->ca != 0;
    if (bc->pathlen) {
        std::uint64_t length;
        if (ASN1_INTEGER_get_uint64(&length, bc->pathlen) != 1) return failure("ASN1_INTEGER_get_uint64");
        if (length > std::numeric_limits<std::uint32_t>::max()) {
            return std::unexpected(error{errc::limit_exceeded, "path length"});
        }
        value.path_length = static_cast<std::uint32_t>(length);
    }
    return {};
}

result<void> usage(byte_view input, key_usage& value)
{
    auto bits = decode<d2i_ASN1_BIT_STRING, ASN1_BIT_STRING_free>(input);
    if (!bits) return failure("d2i_ASN1_BIT_STRING");
    return read_usage(ASN1_STRING_get0_data(bits.get()), ASN1_STRING_length(bits.get()), value);
}

result<void> subject_id(byte_view input, subject_key_identifier& value)
{
    auto id = decode<d2i_ASN1_OCTET_STRING, ASN1_OCTET_STRING_free>(input);
    if (!id) return failure("d2i_ASN1_OCTET_STRING");
    value.key_identifier = contents(id.get());
    return {};
}

result<void> authority_id(byte_view input, authority_key_identifier& value)
{
    auto id = decode<d2i_AUTHORITY_KEYID, AUTHORITY_KEYID_free>(input);
    if (!id) return failure("d2i_AUTHORITY_KEYID");
    if (id->keyid) value.key_identifier = contents(id->keyid);
    if (id->issuer && sk_GENERAL_NAME_num(id->issuer) == 1) {
        auto entry = sk_GENERAL_NAME_value(id->issuer, 0);
        if (entry->type == GEN_DIRNAME) {
            auto name = read_name(entry->d.directoryName);
            if (!name) return std::unexpected(name.error());
            value.named_issuer = std::move(*name);
        }
    }
    return {};
}

result<void> purposes(byte_view input, enhanced_key_usage& value)
{
    auto eku = decode<d2i_EXTENDED_KEY_USAGE, EXTENDED_KEY_USAGE_free>(input);
    if (!eku) return failure("d2i_EXTENDED_KEY_USAGE");
    for (int i = 0; i < sk_ASN1_OBJECT_num(eku.get()); ++i) {
        auto id = oid(sk_ASN1_OBJECT_value(eku.get(), i));
        if (!id) return std::unexpected(id.error());
        value.purposes.push_back(std::move(*id));
    }
    return {};
}

static result<void> policy_id(der::reader& fields, enhanced_key_usage* usage)
{
    auto field = fields.take();
    if (!field || field->tag != 0x06) return der::invalid("policy identifier");
    auto object = decode<d2i_ASN1_OBJECT, ASN1_OBJECT_free>(field->encoded);
    if (!object) return failure("d2i_ASN1_OBJECT");
    if (usage) {
        auto id = oid(object.get());
        if (!id) return std::unexpected(id.error());
        usage->purposes.push_back(std::move(*id));
    }
    return {};
}

// .NET decodes SkipCerts as a DER Int32, including for the implicit [0] and [1] tags.
static bool policy_integer(byte_view value)
{
    if (value.empty() || value.size() > sizeof(std::int32_t)) return false;
    if (value.size() == 1) return true;
    const auto first = der::octet(value[0]);
    const auto second = der::octet(value[1]);
    return !(first == 0 && second < 128) && !(first == 255 && second >= 128);
}

result<void> policy_encoding(const extension& entry, certificate_limits limits, enhanced_key_usage* usage = nullptr)
{
    der::reader input(entry.value);
    auto outer = input.take();
    if (!outer || !input.empty()) return der::invalid("policy extension");
    if (entry.oid == "2.5.29.54") {
        if (outer->tag != 0x02 || !policy_integer(outer->value)) return der::invalid("inhibit any policy");
        return {};
    }
    if (outer->tag != 0x30) return der::invalid("policy sequence");
    der::reader entries(outer->value);
    if (entry.oid == "2.5.29.36") {
        unsigned next = 0x80;
        while (!entries.empty()) {
            auto field = entries.take();
            if (!field || field->tag < next || field->tag > 0x81 || !policy_integer(field->value)) {
                return der::invalid("policy constraints");
            }
            next = field->tag + 1;
        }
        return {};
    }

    const bool mappings = entry.oid == "2.5.29.33";
    std::size_t elements = 1;
    while (!entries.empty()) {
        auto item = entries.take();
        if (!item || item->tag != 0x30) return der::invalid("policy entry");
        der::reader fields(item->value);
        if (auto status = policy_id(fields, usage); !status) return status;
        elements += 2;
        if (mappings) {
            if (auto status = policy_id(fields, nullptr); !status) return status;
            ++elements;
        } else if (!fields.empty()) {
            // PolicyInformation has one optional opaque value. OpenSSL's
            // CERTIFICATEPOLICIES decoder also interprets its qualifiers.
            if (!fields.take()) return der::invalid("policy qualifiers");
            ++elements;
        }
        if (!fields.empty()) return der::invalid("trailing policy fields");
        if (elements > limits.max_elements || limits.max_depth < 3) {
            return std::unexpected(error{errc::limit_exceeded, "policy structure"});
        }
    }
    return {};
}

static result<void> decode_alt_names(byte_view input, subject_alternative_name& value)
{
    auto names = decode<d2i_GENERAL_NAMES, GENERAL_NAMES_free>(input);
    if (!names) return failure("d2i_GENERAL_NAMES");
    for (int i = 0; i < sk_GENERAL_NAME_num(names.get()); ++i) {
        auto name = sk_GENERAL_NAME_value(names.get(), i);
        switch (name->type) {
        case GEN_DNS:
        case GEN_EMAIL:
        case GEN_URI: {
            auto s = name->type == GEN_DNS ? name->d.dNSName :
                name->type == GEN_EMAIL ? name->d.rfc822Name : name->d.uniformResourceIdentifier;
            std::string_view text(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)), ASN1_STRING_length(s));
            if (!std::ranges::all_of(text, [](unsigned char c) { return c < 128; })) {
                return std::unexpected(error{certificate_errc::invalid_extension, "GeneralName text"});
            }
            auto& out = name->type == GEN_DNS ? value.dns_names :
                name->type == GEN_EMAIL ? value.emails : value.uris;
            out.emplace_back(text);
            break;
        }
        case GEN_IPADD: {
            auto length = ASN1_STRING_length(name->d.iPAddress);
            if (length != 4 && length != 16) return std::unexpected(error{certificate_errc::invalid_extension, "IP address"});
            value.ip_addresses.push_back(contents(name->d.iPAddress));
            break;
        }
        default: {
            auto length = i2d_GENERAL_NAME(name, nullptr);
            if (length <= 0) return failure("i2d_GENERAL_NAME");
            auto& encoded = value.other_names.emplace_back(length);
            auto cursor = reinterpret_cast<unsigned char*>(encoded.data());
            if (i2d_GENERAL_NAME(name, &cursor) != length) return failure("i2d_GENERAL_NAME");
        }
        }
    }
    return {};
}

result<void> alt_names(byte_view input, subject_alternative_name& value)
{
    const bool marked = ERR_set_mark() == 1;
    auto status = decode_alt_names(input, value);
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return status;
}

}
