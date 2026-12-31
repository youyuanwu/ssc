module ssc.x509.backend;
import std;
import ssc.native.windows;
import ssc.crypto.windows;
import :windows_certificate;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

static result<bytes> encode(LPCSTR type, const void* object, DWORD flags = 0)
{
    BYTE* data = nullptr;
    DWORD size = 0;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, type, object, flags | CRYPT_ENCODE_ALLOC_FLAG,
        nullptr, &data, &size)) {
        return std::unexpected(error{errc::provider_failure, "CryptEncodeObjectEx", error_source::crypt32, GetLastError()});
    }
    std::unique_ptr<BYTE, decltype(&LocalFree)> owner(data, LocalFree);
    return copy_bytes(data, size);
}

static CRYPT_DATA_BLOB blob(byte_view data)
{
    return {static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(data.data()))};
}

result<bytes> windows_subject(const subject_fields& fields)
{
    std::vector<std::wstring> values(fields.size());
    std::vector<CERT_RDN_ATTR> attributes(fields.size());
    std::vector<CERT_RDN> rdns(fields.size());
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto& [oid, text] = fields[i];
        auto& wide = values[i];
        wide.resize(text.size());
        int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
            wide.data(), static_cast<int>(wide.size()));
        if (!length) return std::unexpected(error{errc::invalid_argument, "subject UTF-8", error_source::win32, GetLastError()});
        wide.resize(length);
        auto& attr = attributes[i];
        attr.pszObjId = const_cast<char*>(oid.c_str());
        attr.dwValueType = oid == szOID_COUNTRY_NAME ? CERT_RDN_PRINTABLE_STRING : CERT_RDN_UTF8_STRING;
        attr.Value = blob(std::as_bytes(std::span(wide)));
        rdns[i] = {1, &attr};
    }
    CERT_NAME_INFO name{static_cast<DWORD>(rdns.size()), rdns.data()};
    return encode(X509_UNICODE_NAME, &name);
}

static result<bytes> encode_locations(const auto& entries, auto location)
{
    // Crypt32's URL choice uses a NUL-terminated WCHAR*. Encode the implicit
    // IA5String by length instead, including empty strings and embedded NULs.
    std::vector<bytes> encoded;
    std::vector<CRYPT_DER_BLOB> fields;
    encoded.reserve(entries.size());
    for (const auto& entry : entries) {
        auto [method, uri] = location(entry);
        auto data = blob(std::as_bytes(std::span(uri)));
        auto name = encode(X509_OCTET_STRING, &data);
        if (!name) return std::unexpected(name.error());
        name->front() = std::byte{0x86};
        if (method) {
            auto oid = encode(X509_OBJECT_IDENTIFIER, &method);
            if (!oid) return std::unexpected(oid.error());
            CRYPT_DER_BLOB description[]{blob(*oid), blob(*name)};
            name = crypto::detail::encode_sequence(description);
        } else {
            // fullName [0] inside distributionPoint [0] inside DistributionPoint.
            for (unsigned tag : {0xa0u, 0xa0u, 0x30u}) {
                auto item = blob(*name);
                name = crypto::detail::encode_sequence(std::span(&item, 1));
                if (!name) return std::unexpected(name.error());
                name->front() = static_cast<std::byte>(tag);
            }
        }
        if (!name) return std::unexpected(name.error());
        fields.push_back(blob(encoded.emplace_back(std::move(*name))));
    }
    return crypto::detail::encode_sequence(fields);
}

static result<bytes> encode_extension(const request_extension& ext)
{
    if (auto bc = std::get_if<basic_constraints>(&ext)) {
        CERT_BASIC_CONSTRAINTS2_INFO info{bc->certificate_authority, bc->path_length.has_value(),
            bc->path_length.value_or(0)};
        return encode(X509_BASIC_CONSTRAINTS2, &info);
    }
    if (auto usage = std::get_if<key_usage>(&ext)) {
        auto flags = std::to_underlying(usage->flags);
        BYTE data[]{static_cast<BYTE>(flags), static_cast<BYTE>(flags >> 8)};
        DWORD count = data[1] ? 2 : 1;
        CRYPT_BIT_BLOB bits{count, data, static_cast<DWORD>(std::countr_zero(data[count - 1]))};
        return encode(X509_KEY_USAGE, &bits);
    }
    if (auto eku = std::get_if<enhanced_key_usage>(&ext)) {
        auto ids = windows::purpose_ids(eku->purposes);
        CERT_ENHKEY_USAGE purposes{static_cast<DWORD>(ids.size()), ids.data()};
        return encode(X509_ENHANCED_KEY_USAGE, &purposes);
    }
    if (auto san = std::get_if<subject_alternative_name>(&ext)) {
        std::vector<std::wstring> dns;
        dns.reserve(san->dns_names.size());
        std::vector<CERT_ALT_NAME_ENTRY> names;
        for (const auto& text : san->dns_names) {
            auto& entry = names.emplace_back();
            entry.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entry.pwszDNSName = dns.emplace_back(text.begin(), text.end()).data();
        }
        for (const auto& ip : san->ip_addresses) {
            auto& entry = names.emplace_back();
            entry.dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            entry.IPAddress = blob(ip);
        }
        CERT_ALT_NAME_INFO info{static_cast<DWORD>(names.size()), names.data()};
        return encode(X509_ALTERNATE_NAME, &info);
    }
    if (auto aia = std::get_if<authority_information_access>(&ext)) {
        return encode_locations(aia->uri_entries(), [](const auto& entry) {
            return std::pair{entry.first.c_str(), std::string_view(entry.second)};
        });
    }
    if (auto cdp = std::get_if<crl_distribution_points>(&ext)) {
        return encode_locations(cdp->uris, [](std::string_view uri) {
            return std::pair<LPCSTR, std::string_view>{nullptr, uri};
        });
    }
    auto id = blob(std::get<subject_key_identifier>(ext).key_identifier);
    return encode(X509_OCTET_STRING, &id);
}

result<bytes> windows_pss_parameters()
{
    auto sha256 = std::to_array(szOID_NIST_sha256);
    auto mgf1 = std::to_array(szOID_RSA_MGF1);
    CRYPT_ALGORITHM_IDENTIFIER hash{sha256.data(), {}};
    CRYPT_RSA_SSA_PSS_PARAMETERS pss{hash, {mgf1.data(), hash}, 32, PKCS_RSA_SSA_PSS_TRAILER_FIELD_BC};
    return encode(PKCS_RSA_SSA_PSS_PARAMETERS, &pss);
}

static result<bytes> sign_object(LPCSTR type, auto& info, const crypto::private_key& signer,
    crypto::signature_scheme scheme)
{
    auto rsa = std::to_array(szOID_RSA_SSA_PSS);
    auto pkcs1 = std::to_array(szOID_RSA_SHA256RSA);
    auto ec = std::to_array(szOID_ECDSA_SHA256);
    bytes parameters;
    if (scheme == crypto::signature_scheme::rsa_pss_sha256) {
        auto encoded = windows_pss_parameters();
        if (!encoded) return std::unexpected(encoded.error());
        parameters = std::move(*encoded);
        info.SignatureAlgorithm = {rsa.data(), blob(parameters)};
    } else if (scheme == crypto::signature_scheme::rsa_pkcs1_sha256) {
        parameters = {std::byte{5}, std::byte{0}};
        info.SignatureAlgorithm = {pkcs1.data(), blob(parameters)};
    } else {
        info.SignatureAlgorithm.pszObjId = ec.data();
    }
    auto tbs = encode(type, &info);
    if (!tbs) return std::unexpected(tbs.error());
    auto signature = signer.sign(scheme, *tbs);
    if (!signature) return std::unexpected(signature.error());
    CERT_SIGNED_CONTENT_INFO signed_object{blob(*tbs), info.SignatureAlgorithm,
        {static_cast<DWORD>(signature->size()), reinterpret_cast<BYTE*>(signature->data()), 0}};
    return encode(X509_CERT, &signed_object, CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG);
}

result<bytes> windows_self_sign(const issuance& request)
{
    auto key = request.signer.public_key();
    if (!key) return std::unexpected(key.error());
    auto spki = key->export_subject_public_key_info();
    CERT_PUBLIC_KEY_INFO* public_info = nullptr;
    DWORD size = 0;
    if (!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, reinterpret_cast<const BYTE*>(spki.data()),
        static_cast<DWORD>(spki.size()), CRYPT_DECODE_ALLOC_FLAG, nullptr, &public_info, &size)) {
        return std::unexpected(error{errc::provider_failure, "CryptDecodeObjectEx(SPKI)", error_source::crypt32, GetLastError()});
    }
    std::unique_ptr<CERT_PUBLIC_KEY_INFO, decltype(&LocalFree)> owner(public_info, LocalFree);
    CERT_INFO info{};
    info.dwVersion = CERT_V3;
    // Crypt32 treats the serial as a signed little-endian integer.
    BYTE serial[9]{};
    for (unsigned i = 0; i < 8; ++i) serial[i] = static_cast<BYTE>(request.serial >> (8 * i));
    info.SerialNumber = {sizeof(serial), serial};
    info.Subject = info.Issuer = blob(request.subject);
    info.SubjectPublicKeyInfo = *public_info;
    info.NotBefore = windows::file_time(request.not_before);
    info.NotAfter = windows::file_time(request.not_after);
    std::vector<bytes> values;
    std::vector<CERT_EXTENSION> extensions;
    values.reserve(request.extensions.size());
    for (const auto& [ext, critical] : request.extensions) {
        auto value = encode_extension(ext);
        if (!value) return std::unexpected(value.error());
        auto oid = std::visit([](const auto& item) { return item.oid; }, ext);
        extensions.push_back({const_cast<char*>(oid.data()), critical, blob(values.emplace_back(std::move(*value)))});
    }
    info.cExtension = static_cast<DWORD>(extensions.size());
    info.rgExtension = extensions.data();
    return sign_object(X509_CERT_TO_BE_SIGNED, info, request.signer, request.scheme);
}

result<bytes> windows_sign_crl(const crl_issuance& request)
{
    const auto& ca = *windows_handle(request.issuer)->pCertInfo;
    CERT_AUTHORITY_KEY_ID2_INFO authority{};
    CERT_ALT_NAME_ENTRY directory{};
    if (!request.key_identifier.empty()) {
        authority.KeyId = blob(request.key_identifier);
    } else {
        directory.dwAltNameChoice = CERT_ALT_NAME_DIRECTORY_NAME;
        directory.DirectoryName = ca.Issuer;
        authority.AuthorityCertIssuer = {1, &directory};
        authority.AuthorityCertSerialNumber = ca.SerialNumber;
    }
    auto aki = encode(X509_AUTHORITY_KEY_ID2, &authority);
    if (!aki) return std::unexpected(aki.error());
    bytes magnitude(request.number.rbegin(), request.number.rend());
    auto value = blob(magnitude);
    auto number = encode(X509_MULTI_BYTE_UINT, &value);
    if (!number) return std::unexpected(number.error());
    auto authority_oid = std::to_array(szOID_AUTHORITY_KEY_IDENTIFIER2);
    auto number_oid = std::to_array(szOID_CRL_NUMBER);
    auto reason_oid = std::to_array(szOID_CRL_REASON_CODE);
    CERT_EXTENSION extensions[]{{authority_oid.data(), false, blob(*aki)}, {number_oid.data(), false, blob(*number)}};

    CRL_INFO info{};
    info.dwVersion = CRL_V2;
    info.Issuer = ca.Subject;
    info.ThisUpdate = windows::file_time(request.this_update);
    info.NextUpdate = windows::file_time(request.next_update);
    info.cExtension = std::size(extensions);
    info.rgExtension = extensions;
    std::vector<CRL_ENTRY> entries(request.entries.size());
    std::vector<bytes> serials(entries.size());
    std::vector<CERT_EXTENSION> reasons(entries.size());
    std::map<revocation_reason, bytes> encoded_reasons;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        const auto& source = request.entries[i];
        serials[i].assign(source.serial_number.rbegin(), source.serial_number.rend());
        entries[i].SerialNumber = blob(serials[i]);
        entries[i].RevocationDate = windows::file_time(source.revocation_time);
        if (source.reason) {
            auto [it, added] = encoded_reasons.try_emplace(*source.reason);
            if (added) {
                DWORD reason = std::to_underlying(*source.reason);
                auto data = encode(X509_ENUMERATED, &reason);
                if (!data) return std::unexpected(data.error());
                it->second = std::move(*data);
            }
            reasons[i] = {reason_oid.data(), false, blob(it->second)};
            entries[i].cExtension = 1;
            entries[i].rgExtension = &reasons[i];
        }
    }
    info.cCRLEntry = static_cast<DWORD>(entries.size());
    info.rgCRLEntry = entries.data();
    return sign_object(X509_CERT_CRL_TO_BE_SIGNED, info, request.signer, request.scheme);
}

}
