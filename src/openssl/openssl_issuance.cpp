module ssc.x509.backend;
import std;
import ssc.native.openssl;
import ssc.crypto.openssl;
import :openssl_names;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

static std::unexpected<error> issuance_error(std::string_view operation)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

result<bytes> openssl_subject(const subject_fields& fields)
{
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
    if (!name) return issuance_error("X509_NAME_new");
    for (const auto& [oid, text] : fields) {
        if (!X509_NAME_add_entry_by_txt(name.get(), oid.c_str(), MBSTRING_UTF8,
            reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()), -1, 0)) {
            return std::unexpected(error{errc::invalid_argument, "X509_NAME_add_entry_by_txt",
                error_source::openssl, ERR_peek_last_error()});
        }
    }
    return openssl::encode_der<i2d_X509_NAME>(name.get());
}

static bool set_name(GENERAL_NAME* name, int type, const void* data, std::size_t size)
{
    auto string = ASN1_STRING_type_new(type == GEN_IPADD ? V_ASN1_OCTET_STRING : V_ASN1_IA5STRING);
    if (!string) return false;
    GENERAL_NAME_set0_value(name, type, string);
    return ASN1_STRING_set(string, data, static_cast<int>(size)) == 1;
}

static bool append_name(GENERAL_NAMES* names, int type, const void* data, std::size_t size)
{
    std::unique_ptr<GENERAL_NAME, decltype(&GENERAL_NAME_free)> name(GENERAL_NAME_new(), GENERAL_NAME_free);
    if (!name || !set_name(name.get(), type, data, size) || sk_GENERAL_NAME_push(names, name.get()) <= 0) return false;
    name.release();
    return true;
}

static result<void> add_names(X509* cert, const subject_alternative_name& value, bool critical)
{
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(GENERAL_NAMES_new(), GENERAL_NAMES_free);
    if (!names) return issuance_error("GENERAL_NAMES_new");
    for (const auto& dns : value.dns_names) {
        if (!append_name(names.get(), GEN_DNS, dns.data(), dns.size())) return issuance_error("DNS SAN");
    }
    for (const auto& ip : value.ip_addresses) {
        if (!append_name(names.get(), GEN_IPADD, ip.data(), ip.size())) return issuance_error("IP SAN");
    }
    if (X509_add1_ext_i2d(cert, NID_subject_alt_name, names.get(), critical, X509V3_ADD_DEFAULT) != 1) {
        return issuance_error("X509_add1_ext_i2d(SAN)");
    }
    return {};
}

static result<void> add_extension(X509* cert, const request_extension& ext, bool critical)
{
    auto add = [&](int nid, void* value) -> result<void> {
        if (X509_add1_ext_i2d(cert, nid, value, critical, X509V3_ADD_DEFAULT) != 1) {
            return issuance_error("X509_add1_ext_i2d");
        }
        return {};
    };
    if (auto bc = std::get_if<basic_constraints>(&ext)) {
        std::unique_ptr<BASIC_CONSTRAINTS, decltype(&BASIC_CONSTRAINTS_free)> value(
            BASIC_CONSTRAINTS_new(), BASIC_CONSTRAINTS_free);
        if (!value) return issuance_error("BASIC_CONSTRAINTS_new");
        value->ca = bc->certificate_authority ? 0xff : 0;
        if (bc->path_length) {
            value->pathlen = ASN1_INTEGER_new();
            if (!value->pathlen || !ASN1_INTEGER_set_uint64(value->pathlen, *bc->path_length)) {
                return issuance_error("path length");
            }
        }
        return add(NID_basic_constraints, value.get());
    }
    if (auto usage = std::get_if<key_usage>(&ext)) {
        std::unique_ptr<ASN1_BIT_STRING, decltype(&ASN1_BIT_STRING_free)> bits(
            ASN1_BIT_STRING_new(), ASN1_BIT_STRING_free);
        if (!bits) return issuance_error("ASN1_BIT_STRING_new");
        auto flags = std::to_underlying(usage->flags);
        for (int i = 0; i < 9; ++i) {
            if ((flags & (i == 8 ? 0x8000 : 0x80 >> i)) && !ASN1_BIT_STRING_set_bit(bits.get(), i, 1)) {
                return issuance_error("ASN1_BIT_STRING_set_bit");
            }
        }
        return add(NID_key_usage, bits.get());
    }
    if (auto eku = std::get_if<enhanced_key_usage>(&ext)) {
        std::unique_ptr<EXTENDED_KEY_USAGE, decltype(&EXTENDED_KEY_USAGE_free)> purposes(
            EXTENDED_KEY_USAGE_new(), EXTENDED_KEY_USAGE_free);
        if (!purposes) return issuance_error("EXTENDED_KEY_USAGE_new");
        for (const auto& oid : eku->purposes) {
            auto object = OBJ_txt2obj(oid.c_str(), 1);
            if (!object || !sk_ASN1_OBJECT_push(purposes.get(), object)) {
                ASN1_OBJECT_free(object);
                return issuance_error("EKU OID");
            }
        }
        return add(NID_ext_key_usage, purposes.get());
    }
    if (auto san = std::get_if<subject_alternative_name>(&ext)) return add_names(cert, *san, critical);
    if (auto aia = std::get_if<authority_information_access>(&ext)) {
        std::unique_ptr<AUTHORITY_INFO_ACCESS, decltype(&AUTHORITY_INFO_ACCESS_free)> items(
            AUTHORITY_INFO_ACCESS_new(), AUTHORITY_INFO_ACCESS_free);
        if (!items) return issuance_error("AUTHORITY_INFO_ACCESS_new");
        for (const auto& [method, uri] : aia->uri_entries()) {
            std::unique_ptr<ACCESS_DESCRIPTION, decltype(&ACCESS_DESCRIPTION_free)> item(
                ACCESS_DESCRIPTION_new(), ACCESS_DESCRIPTION_free);
            if (!item) return issuance_error("ACCESS_DESCRIPTION_new");
            ASN1_OBJECT_free(item->method);
            item->method = OBJ_txt2obj(method.c_str(), 1);
            if (!item->method || !set_name(item->location, GEN_URI, uri.data(), uri.size()) ||
                sk_ACCESS_DESCRIPTION_push(items.get(), item.get()) <= 0) return issuance_error("AIA access description");
            item.release();
        }
        return add(NID_info_access, items.get());
    }
    if (auto cdp = std::get_if<crl_distribution_points>(&ext)) {
        std::unique_ptr<CRL_DIST_POINTS, decltype(&CRL_DIST_POINTS_free)> points(
            CRL_DIST_POINTS_new(), CRL_DIST_POINTS_free);
        if (!points) return issuance_error("CRL_DIST_POINTS_new");
        for (const auto& uri : cdp->uris) {
            std::unique_ptr<DIST_POINT, decltype(&DIST_POINT_free)> point(DIST_POINT_new(), DIST_POINT_free);
            if (!point) return issuance_error("DIST_POINT_new");
            point->distpoint = DIST_POINT_NAME_new();
            if (!point->distpoint) return issuance_error("DIST_POINT_NAME_new");
            point->distpoint->type = 0; // fullName
            auto& names = point->distpoint->name.fullname;
            names = GENERAL_NAMES_new();
            if (!names || !append_name(names, GEN_URI, uri.data(), uri.size()) ||
                sk_DIST_POINT_push(points.get(), point.get()) <= 0) return issuance_error("CRL distribution point");
            point.release();
        }
        return add(NID_crl_distribution_points, points.get());
    }
    const auto& id = std::get<subject_key_identifier>(ext).key_identifier;
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> value(
        ASN1_OCTET_STRING_new(), ASN1_OCTET_STRING_free);
    if (!value || !ASN1_OCTET_STRING_set(value.get(), reinterpret_cast<const unsigned char*>(id.data()),
        static_cast<int>(id.size()))) return issuance_error("ASN1_OCTET_STRING_set");
    return add(NID_subject_key_identifier, value.get());
}

static bool set_validity_time(ASN1_TIME* field, std::chrono::sys_seconds value)
{
    // OpenSSL 3 uses the Windows CRT's range-limited gmtime_s for the base time.
    // Only convert the Unix epoch there; let OpenSSL apply the validated offset.
    const auto day = std::chrono::floor<std::chrono::days>(value);
    return ASN1_TIME_adj(field, 0, static_cast<int>(day.time_since_epoch().count()),
        static_cast<long>((value - day).count())) != nullptr;
}

static result<bytes> build_certificate(const issuance& request)
{
    std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
    auto cursor = reinterpret_cast<const unsigned char*>(request.subject.data());
    std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> subject(
        d2i_X509_NAME(nullptr, &cursor, static_cast<long>(request.subject.size())), X509_NAME_free);
    if (!cert || !subject || !X509_set_version(cert.get(), 2) ||
        !ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), request.serial) ||
        !X509_set_subject_name(cert.get(), subject.get()) || !X509_set_issuer_name(cert.get(), subject.get()) ||
        !set_validity_time(X509_getm_notBefore(cert.get()), request.not_before) ||
        !set_validity_time(X509_getm_notAfter(cert.get()), request.not_after)) {
        return issuance_error("OpenSSL self-signed certificate fields");
    }
    for (const auto& [ext, critical] : request.extensions) {
        if (auto status = add_extension(cert.get(), ext, critical); !status) return std::unexpected(status.error());
    }
    auto status = crypto::detail::sign_certificate(request.signer, request.scheme, cert.get());
    if (!status) return std::unexpected(status.error());
    return openssl::encode_der<i2d_X509>(cert.get());
}

result<bytes> openssl_self_sign(const issuance& request)
{
    const bool marked = ERR_set_mark() == 1;
    auto encoded = build_certificate(request);
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return encoded;
}

// Decode the signed INTEGER contents without losing negative serials or
// confusing a CRL number's unsigned magnitude with a signed serial.
static auto crl_integer(byte_view value, bool magnitude)
{
    bool pad = magnitude && value.front() >= std::byte{0x80};
    int size = static_cast<int>(value.size()) + pad;
    bytes der(ASN1_object_size(0, size, V_ASN1_INTEGER));
    auto cursor = reinterpret_cast<unsigned char*>(der.data());
    ASN1_put_object(&cursor, 0, size, V_ASN1_INTEGER, 0);
    if (pad) *cursor++ = 0;
    std::memcpy(cursor, value.data(), value.size());
    return openssl::decode<d2i_ASN1_INTEGER, ASN1_INTEGER_free>(der);
}

static result<bytes> build_crl(const crl_issuance& request)
{
    std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)> crl(X509_CRL_new(), X509_CRL_free);
    std::unique_ptr<ASN1_TIME, decltype(&ASN1_TIME_free)> time(ASN1_TIME_new(), ASN1_TIME_free);
    auto issuer = openssl_handle(request.issuer);
    if (!crl || !time || !X509_CRL_set_version(crl.get(), 1) ||
        !X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer)) ||
        !set_validity_time(time.get(), request.this_update) || !X509_CRL_set1_lastUpdate(crl.get(), time.get()) ||
        !set_validity_time(time.get(), request.next_update) || !X509_CRL_set1_nextUpdate(crl.get(), time.get())) {
        return issuance_error("OpenSSL CRL fields");
    }
    for (const auto& source : request.entries) {
        std::unique_ptr<X509_REVOKED, decltype(&X509_REVOKED_free)> entry(X509_REVOKED_new(), X509_REVOKED_free);
        auto serial = crl_integer(source.serial_number, false);
        if (!entry || !serial || !X509_REVOKED_set_serialNumber(entry.get(), serial.get()) ||
            !set_validity_time(time.get(), source.revocation_time) || !X509_REVOKED_set_revocationDate(entry.get(), time.get())) {
            return issuance_error("OpenSSL CRL entry");
        }
        if (source.reason) {
            std::unique_ptr<ASN1_ENUMERATED, decltype(&ASN1_ENUMERATED_free)> reason(
                ASN1_ENUMERATED_new(), ASN1_ENUMERATED_free);
            if (!reason || !ASN1_ENUMERATED_set(reason.get(), std::to_underlying(*source.reason)) ||
                X509_REVOKED_add1_ext_i2d(entry.get(), NID_crl_reason, reason.get(), 0, X509V3_ADD_DEFAULT) != 1) {
                return issuance_error("X509_REVOKED_add1_ext_i2d");
            }
        }
        if (!X509_CRL_add0_revoked(crl.get(), entry.get())) return issuance_error("X509_CRL_add0_revoked");
        entry.release();
    }
    X509V3_CTX context{};
    X509V3_set_ctx(&context, issuer, nullptr, nullptr, crl.get(), 0);
    std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> authority(
        X509V3_EXT_nconf_nid(nullptr, &context, NID_authority_key_identifier,
            request.key_identifier.empty() ? "issuer:always" : "keyid:always"), X509_EXTENSION_free);
    auto number = crl_integer(request.number, true);
    if (!authority || !X509_CRL_add_ext(crl.get(), authority.get(), -1) || !number ||
        X509_CRL_add1_ext_i2d(crl.get(), NID_crl_number, number.get(), 0, X509V3_ADD_DEFAULT) != 1) {
        return issuance_error("OpenSSL CRL extensions");
    }
    auto status = crypto::detail::sign_crl(request.signer, request.scheme, crl.get());
    if (!status) return std::unexpected(status.error());
    return openssl::encode_der<i2d_X509_CRL>(crl.get(), crl_limits{}.max_der_bytes);
}

result<bytes> openssl_sign_crl(const crl_issuance& request)
{
    const bool marked = ERR_set_mark() == 1;
    auto encoded = build_crl(request);
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return encoded;
}

}
