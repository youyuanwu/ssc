module ssc.x509.backend;
import std;
import ssc.native.openssl;
import ssc.crypto.openssl;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

static std::unexpected<error> issuance_error(std::string_view operation)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

template<auto Encode, class T>
static result<bytes> encode_der(const T* value)
{
    int size = Encode(value, nullptr);
    if (size <= 0) return issuance_error("OpenSSL certificate encoding");
    bytes output(size);
    auto cursor = reinterpret_cast<unsigned char*>(output.data());
    if (Encode(value, &cursor) != size) return issuance_error("OpenSSL certificate encoding");
    return output;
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
    return encode_der<i2d_X509_NAME>(name.get());
}

static result<void> add_names(X509* cert, const subject_alternative_name& value, bool critical)
{
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(GENERAL_NAMES_new(), GENERAL_NAMES_free);
    if (!names) return issuance_error("GENERAL_NAMES_new");
    auto append = [&](int type, const void* data, std::size_t size) {
        std::unique_ptr<GENERAL_NAME, decltype(&GENERAL_NAME_free)> name(GENERAL_NAME_new(), GENERAL_NAME_free);
        if (!name) return false;
        auto string = ASN1_STRING_type_new(type == GEN_DNS ? V_ASN1_IA5STRING : V_ASN1_OCTET_STRING);
        if (!string) return false;
        GENERAL_NAME_set0_value(name.get(), type, string);
        if (!ASN1_STRING_set(string, data, static_cast<int>(size)) || !sk_GENERAL_NAME_push(names.get(), name.get())) {
            return false;
        }
        name.release();
        return true;
    };
    for (const auto& dns : value.dns_names) {
        if (!append(GEN_DNS, dns.data(), dns.size())) return issuance_error("DNS SAN");
    }
    for (const auto& ip : value.ip_addresses) {
        if (!append(GEN_IPADD, ip.data(), ip.size())) return issuance_error("IP SAN");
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

result<bytes> openssl_self_sign(const issuance& request)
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
    return encode_der<i2d_X509>(cert.get());
}

}
