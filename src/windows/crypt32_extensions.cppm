module ssc.x509.backend:windows_extensions;
import std;
import ssc.native.windows;
import :types;
import :windows_names;
import ssc.x509.der;

using namespace ssc::native::windows;

namespace ssc::x509::detail::windows {

result<void> constraints(byte_view input, basic_constraints& value)
{
    auto bc = decode_object<CERT_BASIC_CONSTRAINTS2_INFO>(X509_BASIC_CONSTRAINTS2, input);
    if (!bc) return win_error("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)");
    value.certificate_authority = bc->fCA != false;
    if (bc->fPathLenConstraint) value.path_length = bc->dwPathLenConstraint;
    return {};
}

result<void> usage(byte_view input, key_usage& value)
{
    auto bits = decode_object<CRYPT_BIT_BLOB>(X509_KEY_USAGE, input);
    if (!bits) return win_error("CryptDecodeObjectEx(X509_KEY_USAGE)");
    return read_usage(bits->pbData, bits->cbData, value);
}

result<void> subject_id(byte_view input, subject_key_identifier& value)
{
    auto id = decode_object<CRYPT_DATA_BLOB>(X509_OCTET_STRING, input);
    if (!id) return win_error("CryptDecodeObjectEx(X509_OCTET_STRING)");
    value.key_identifier = copy_bytes(id->pbData, id->cbData);
    return {};
}

result<void> authority_id(byte_view input, authority_key_identifier& value)
{
    auto id = decode_object<CERT_AUTHORITY_KEY_ID2_INFO>(X509_AUTHORITY_KEY_ID2, input);
    if (!id) return win_error("CryptDecodeObjectEx(X509_AUTHORITY_KEY_ID2)");
    if (id->KeyId.cbData) value.key_identifier = copy_bytes(id->KeyId.pbData, id->KeyId.cbData);
    const auto& issuer = id->AuthorityCertIssuer;
    if (issuer.cAltEntry == 1 && issuer.rgAltEntry[0].dwAltNameChoice == CERT_ALT_NAME_DIRECTORY_NAME) {
        const auto& blob = issuer.rgAltEntry[0].DirectoryName;
        auto name = decode_name(std::as_bytes(std::span(blob.pbData, blob.cbData)));
        if (!name) return std::unexpected(name.error());
        value.named_issuer = std::move(*name);
    }
    return {};
}

result<void> purposes(byte_view input, enhanced_key_usage& value)
{
    auto eku = decode_object<CERT_ENHKEY_USAGE>(X509_ENHANCED_KEY_USAGE, input);
    if (!eku) return win_error("CryptDecodeObjectEx(X509_ENHANCED_KEY_USAGE)");
    for (DWORD i = 0; i < eku->cUsageIdentifier; ++i) value.purposes.emplace_back(eku->rgpszUsageIdentifier[i]);
    return {};
}

result<void> alt_names(byte_view input, subject_alternative_name& value)
{
    // Crypt32 truncates trailing NULs and rejects interior NULs in IA5Strings.
    // Preserve the full length; only the hostname matcher permits such entries.
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("subject alternative name");
    der::reader raw(sequence->value);
    while (!raw.empty()) {
        auto item = raw.take();
        if (!item) return der::invalid("GeneralName");
        switch (item->tag) {
        case 0x81:
        case 0x82:
        case 0x86: {
            if (!std::ranges::all_of(item->value, [](std::byte b) { return der::octet(b) < 128; })) {
                return der::invalid("GeneralName text");
            }
            auto& out = item->tag == 0x82 ? value.dns_names : item->tag == 0x81 ? value.emails : value.uris;
            out.emplace_back(reinterpret_cast<const char*>(item->value.data()), item->value.size());
            break;
        }
        case 0x87:
            if (item->value.size() != 4 && item->value.size() != 16) return der::invalid("IP address");
            value.ip_addresses.emplace_back(item->value.begin(), item->value.end());
            break;
        default:
            if (item->value.empty()) return der::invalid("GeneralName");
            value.other_names.emplace_back(item->encoded.begin(), item->encoded.end());
        }
    }
    if (!value.other_names.empty() && !decode_object<CERT_ALT_NAME_INFO>(X509_ALTERNATE_NAME, input)) {
        return win_error("CryptDecodeObjectEx(X509_ALTERNATE_NAME)");
    }
    return {};
}

}
