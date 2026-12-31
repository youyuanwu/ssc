module ssc.x509.backend;
import std;
import ssc.native.openssl;
import ssc.x509.pkcs12;
import :openssl_names;
import :openssl_extensions;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

using namespace openssl;

bool openssl_valid_utf8(std::string_view text)
{
    while (!text.empty()) {
        unsigned long code = 0;
        int count = UTF8_getc(reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()), &code);
        if (count <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) return false;
        text.remove_prefix(count);
    }
    return true;
}

struct openssl_certificate final : certificate_impl {
    using owner = std::unique_ptr<X509, decltype(&X509_free)>;
    openssl_certificate(provider_context ctx, certificate_limits limits, owner cert, bytes der)
        : certificate_impl(ctx, limits, openssl_backend), cert_(std::move(cert)), der_(std::move(der)) {}

    byte_view encoded() const noexcept override { return der_; }
    result<bytes> legacy_sha1_thumbprint() const override
    {
        bytes value(20);
        std::size_t size = 0;
        if (EVP_Q_digest(nullptr, "SHA1", nullptr, der_.data(), der_.size(),
            reinterpret_cast<unsigned char*>(value.data()), &size) != 1 || size != value.size()) {
            return failure("EVP_Q_digest(SHA1)", errc::provider_failure);
        }
        return value;
    }
    X509* get() const noexcept { return cert_.get(); }
    unsigned version() const noexcept override { return static_cast<unsigned>(X509_get_version(cert_.get()) + 1); }
    result<std::string> signature_algorithm() const override
    {
        const ASN1_OBJECT* id = nullptr;
        X509_ALGOR_get0(&id, nullptr, nullptr, X509_get0_tbs_sigalg(cert_.get()));
        return oid(id);
    }
    result<std::string> key_algorithm() const override
    {
        ASN1_OBJECT* id = nullptr;
        if (X509_PUBKEY_get0_param(&id, nullptr, nullptr, nullptr, X509_get_X509_PUBKEY(cert_.get())) != 1) {
            return failure("X509_PUBKEY_get0_param");
        }
        return oid(id);
    }
    result<unsigned> key_size() const override
    {
        auto key = X509_get0_pubkey(cert_.get());
        if (!key) return failure("X509_get0_pubkey");
        int bits = EVP_PKEY_get_bits(key);
        if (bits <= 0) return failure("EVP_PKEY_get_bits", errc::provider_failure);
        return static_cast<unsigned>(bits);
    }
    result<chain_status_flags> unknown_revocation_flags() const override
    {
        return chain_status_flags::revocation_status_unknown | chain_status_flags::offline_revocation;
    }
    result<byte_view> encoded_name(bool for_issuer) const override
    {
        return name_der(for_issuer ? X509_get_issuer_name(cert_.get()) : X509_get_subject_name(cert_.get()));
    }
    result<bool> matches_name(bool for_issuer, byte_view candidate) const override
    {
        auto name = for_issuer ? X509_get_issuer_name(cert_.get()) : X509_get_subject_name(cert_.get());
        const bool marked = ERR_set_mark() == 1;
        auto other = decode<d2i_X509_NAME, X509_NAME_free>(candidate);
        int comparison = other ? X509_NAME_cmp(name, other.get()) : -2;
        auto code = ERR_peek_last_error();
        if (marked) ERR_pop_to_mark();
        else ERR_clear_error();
        if (comparison == -2) {
            return std::unexpected(error{errc::provider_failure, other ? "X509_NAME_cmp" : "d2i_X509_NAME",
                error_source::openssl, code});
        }
        return comparison == 0;
    }
    result<distinguished_name> subject() const override { return read_name(X509_get_subject_name(cert_.get())); }
    result<distinguished_name> issuer() const override { return read_name(X509_get_issuer_name(cert_.get())); }
    result<std::string> hostname_common_name() const override
    {
        const bool marked = ERR_set_mark() == 1;
        auto cn = hostname_cn(X509_get_subject_name(cert_.get()));
        if (marked) ERR_pop_to_mark();
        else ERR_clear_error();
        return cn;
    }
    result<std::string> attribute(const char* id, bool for_issuer) const override
    {
        auto name = for_issuer ? X509_get_issuer_name(cert_.get()) : X509_get_subject_name(cert_.get());
        int nid = OBJ_txt2nid(id);
        if (nid == NID_undef) return failure("OBJ_txt2nid", errc::provider_failure);
        int index = -1;
        for (;;) {
            int next = X509_NAME_get_index_by_NID(name, nid, index);
            if (next == -1) break;
            if (next < 0) return failure("X509_NAME_get_index_by_NID");
            index = next;
        }
        if (index == -1) return std::string{};
        return utf8(X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, index)));
    }
    result<bytes> serial_number() const override { return contents(X509_get0_serialNumber(cert_.get())); }
    result<std::chrono::sys_seconds> not_before() const override { return read_time(X509_get0_notBefore(cert_.get())); }
    result<std::chrono::sys_seconds> not_after() const override { return read_time(X509_get0_notAfter(cert_.get())); }

    result<std::optional<extension>> find_extension(const std::string& id) const override
    {
        std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> object(
            OBJ_txt2obj(id.c_str(), 1), ASN1_OBJECT_free);
        if (!object) return failure("OBJ_txt2obj");
        int index = X509_get_ext_by_OBJ(cert_.get(), object.get(), -1);
        if (index == -1) return std::optional<extension>{};
        if (X509_get_ext_by_OBJ(cert_.get(), object.get(), index) != -1) {
            return std::unexpected(error{certificate_errc::duplicate_extension, "duplicate extension"});
        }
        auto ext = X509_get_ext(cert_.get(), index);
        return extension{id, X509_EXTENSION_get_critical(ext) != 0, contents(X509_EXTENSION_get_data(ext))};
    }

    result<std::vector<extension>> extensions() const override
    {
        std::vector<extension> entries;
        auto count = X509_get_ext_count(cert_.get());
        entries.reserve(count);
        for (int i = 0; i < count; ++i) {
            auto ext = X509_get_ext(cert_.get(), i);
            auto id = oid(X509_EXTENSION_get_object(ext));
            if (!id) return std::unexpected(id.error());
            entries.push_back({std::move(*id), X509_EXTENSION_get_critical(ext) != 0,
                contents(X509_EXTENSION_get_data(ext))});
        }
        return entries;
    }

private:
    owner cert_;
    bytes der_;
};

X509* openssl_handle(const certificate& cert)
{
    if (cert.selected_provider() != provider::openssl) return nullptr;
    return static_cast<const openssl_certificate&>(backend::native(cert)).get();
}

static result<bytes> encode_pkcs7(std::span<const certificate> certificates)
{
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> message(
        PKCS7_sign(nullptr, nullptr, nullptr, nullptr, PKCS7_PARTIAL | PKCS7_DETACHED), PKCS7_free);
    if (!message) return failure("PKCS7_sign", errc::provider_failure);
    for (const auto& cert : certificates) {
        auto native = openssl_handle(cert);
        if (!native) return std::unexpected(error{errc::provider_mismatch, "PKCS7 certificate"});
        if (PKCS7_add_certificate(message.get(), native) != 1) {
            return failure("PKCS7_add_certificate", errc::provider_failure);
        }
    }
    int length = i2d_PKCS7(message.get(), nullptr);
    if (length <= 0) return failure("i2d_PKCS7", errc::provider_failure);
    bytes output(length);
    auto cursor = reinterpret_cast<unsigned char*>(output.data());
    if (i2d_PKCS7(message.get(), &cursor) != length) return failure("i2d_PKCS7", errc::provider_failure);
    return output;
}

static result<certificate_ptr> load_openssl(provider_context ctx, certificate_limits limits,
    byte_view der, bytes* storage)
{
    auto cert = decode<d2i_X509, X509_free>(der);
    if (!cert) return failure("d2i_X509");
    auto x = cert.get();
    auto version = X509_get_version(x);
    auto count = X509_get_ext_count(x);
    const ASN1_BIT_STRING *issuer_id, *subject_id;
    X509_get0_uids(x, &issuer_id, &subject_id);
    if (version < 0 || version > 2 || (version < 2 && count) || (!version && (issuer_id || subject_id))) {
        return std::unexpected(error{certificate_errc::invalid_encoding, "certificate version"});
    }
    auto serial = X509_get0_serialNumber(x);
    if (ASN1_STRING_type(serial) == V_ASN1_NEG_INTEGER) {
        return std::unexpected(error{certificate_errc::invalid_encoding, "serial number"});
    }
    if (!ASN1_TIME_check(X509_get0_notBefore(x)) || !ASN1_TIME_check(X509_get0_notAfter(x))) {
        return std::unexpected(error{certificate_errc::invalid_encoding, "certificate validity"});
    }
    return std::make_shared<openssl_certificate>(ctx, limits, std::move(cert),
        storage ? std::move(*storage) : bytes(der.begin(), der.end()));
}

const backend openssl_backend{encode_pkcs7, pkcs12::openssl_verify_mac, pkcs12::openssl_export, load_openssl, decode_name,
    openssl::constraints, openssl::usage, openssl::purposes, openssl::alt_names,
    openssl::subject_id, openssl::authority_id, openssl_valid_utf8,
    openssl_subject, openssl_self_sign, openssl_sign_crl, openssl_chain, openssl_crl, openssl_memory};

}
