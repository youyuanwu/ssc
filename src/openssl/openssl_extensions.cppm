module;

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509v3.h>

module ssc.x509.backend:openssl_extensions;
import std;
import :types;
import :openssl_names;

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

result<void> alt_names(byte_view input, subject_alternative_name& value)
{
    auto names = decode<d2i_GENERAL_NAMES, GENERAL_NAMES_free>(input);
    if (!names) return failure("d2i_GENERAL_NAMES");
    if (sk_GENERAL_NAME_num(names.get()) == 0) {
        return std::unexpected(error{certificate_errc::invalid_extension, "subject alternative name"});
    }
    for (int i = 0; i < sk_GENERAL_NAME_num(names.get()); ++i) {
        auto name = sk_GENERAL_NAME_value(names.get(), i);
        switch (name->type) {
        case GEN_DNS:
        case GEN_EMAIL:
        case GEN_URI: {
            auto s = name->type == GEN_DNS ? name->d.dNSName :
                name->type == GEN_EMAIL ? name->d.rfc822Name : name->d.uniformResourceIdentifier;
            std::string_view text(reinterpret_cast<const char*>(ASN1_STRING_get0_data(s)), ASN1_STRING_length(s));
            if (text.empty() || !std::ranges::all_of(text, [](unsigned char c) { return c && c < 128; })) {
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

}
