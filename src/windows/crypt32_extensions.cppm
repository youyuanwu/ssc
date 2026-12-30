module;

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

module ssc.x509.backend:windows_extensions;
import std;
import :types;
import :windows_names;
import ssc.x509.der;

namespace ssc::x509::detail::windows {

result<void> constraints(byte_view input, basic_constraints& value)
{
    auto bc = decode_object<CERT_BASIC_CONSTRAINTS2_INFO>(X509_BASIC_CONSTRAINTS2, input);
    if (!bc) return win_error("CryptDecodeObjectEx(X509_BASIC_CONSTRAINTS2)");
    value.certificate_authority = bc->fCA != FALSE;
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
    auto names = decode_object<CERT_ALT_NAME_INFO>(X509_ALTERNATE_NAME, input);
    if (!names) return win_error("CryptDecodeObjectEx(X509_ALTERNATE_NAME)");
    if (!names->cAltEntry) return der::invalid("subject alternative name");
    // Crypt32 returns NUL-terminated strings and drops the original GeneralName tags.
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("subject alternative name");
    der::reader raw(sequence->value);
    for (DWORD i = 0; i < names->cAltEntry; ++i) {
        auto item = raw.take();
        const auto& entry = names->rgAltEntry[i];
        if (!item || item->value.empty() || (item->tag & 31) + 1 != entry.dwAltNameChoice) {
            return der::invalid("GeneralName");
        }
        switch (entry.dwAltNameChoice) {
        case CERT_ALT_NAME_DNS_NAME:
        case CERT_ALT_NAME_RFC822_NAME:
        case CERT_ALT_NAME_URL: {
            auto kind = entry.dwAltNameChoice;
            auto text = kind == CERT_ALT_NAME_DNS_NAME ? entry.pwszDNSName :
                kind == CERT_ALT_NAME_RFC822_NAME ? entry.pwszRfc822Name : entry.pwszURL;
            if (!text || !std::ranges::equal(std::wstring_view(text), item->value,
                [](wchar_t c, std::byte b) { return c < 128 && c == der::octet(b); })) {
                return der::invalid("GeneralName text");
            }
            auto& out = kind == CERT_ALT_NAME_DNS_NAME ? value.dns_names :
                kind == CERT_ALT_NAME_RFC822_NAME ? value.emails : value.uris;
            out.emplace_back(reinterpret_cast<const char*>(item->value.data()), item->value.size());
            break;
        }
        case CERT_ALT_NAME_IP_ADDRESS:
            if (entry.IPAddress.cbData != 4 && entry.IPAddress.cbData != 16) return der::invalid("IP address");
            value.ip_addresses.push_back(copy_bytes(entry.IPAddress.pbData, entry.IPAddress.cbData));
            break;
        default:
            value.other_names.emplace_back(item->encoded.begin(), item->encoded.end());
        }
    }
    if (!raw.empty()) return der::invalid("GeneralName");
    return {};
}

}
