#ifdef SSC_BUILD_MODULES
module;
#else
#include "../x509_backend.hpp"
#include <algorithm>
#include <ctime>
#include <limits>
#include <type_traits>
#endif

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/x509v3.h>

#ifdef SSC_BUILD_MODULES
module ssc.x509.backend;
import std;
#endif

namespace ssc::x509::detail {

static std::unexpected<error> failure(std::string_view operation,
    std::error_code code = certificate_errc::invalid_encoding)
{
    return std::unexpected(error{code, operation, error_source::openssl, ERR_peek_last_error()});
}

static result<bytes> decode_base64(std::string_view text, std::size_t size)
{
    bytes output(text.size() / 4 * 3);
    auto count = EVP_DecodeBlock(reinterpret_cast<unsigned char*>(output.data()),
        reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()));
    if (count != static_cast<int>(output.size())) return failure("EVP_DecodeBlock");
    output.resize(size);
    return output;
}

static result<std::string> encode_pem(byte_view der, const char* label)
{
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
    if (!bio || PEM_write_bio(bio.get(), label, "",
        reinterpret_cast<const unsigned char*>(der.data()), static_cast<long>(der.size())) <= 0) {
        return failure("PEM_write_bio", errc::provider_failure);
    }
    char* text = nullptr;
    auto length = BIO_get_mem_data(bio.get(), &text);
    if (length <= 0) return failure("BIO_get_mem_data", errc::provider_failure);
    if (text[length - 1] == '\n') --length;
    return std::string(text, length);
}

template<auto Decode, auto Free>
static auto decode(byte_view input)
{
    auto cursor = reinterpret_cast<const unsigned char*>(input.data());
    auto end = cursor + input.size();
    auto raw = Decode(nullptr, &cursor, static_cast<long>(input.size()));
    std::unique_ptr<std::remove_pointer_t<decltype(raw)>, decltype(Free)> owner(raw, Free);
    if (cursor != end) owner.reset();
    return owner;
}

static result<std::string> oid(const ASN1_OBJECT* object)
{
    auto length = OBJ_obj2txt(nullptr, 0, object, 1);
    if (length <= 0) return failure("OBJ_obj2txt");
    std::string text(length, '\0');
    if (OBJ_obj2txt(text.data(), length + 1, object, 1) != length) return failure("OBJ_obj2txt");
    return text;
}

static bytes contents(const ASN1_STRING* value)
{
    return copy_bytes(ASN1_STRING_get0_data(value), ASN1_STRING_length(value));
}

static result<std::string> utf8(const ASN1_STRING* value)
{
    unsigned char* text = nullptr;
    int size = ASN1_STRING_to_UTF8(&text, value);
    if (size < 0) return failure("ASN1_STRING_to_UTF8");
    auto release = [](unsigned char* p) { OPENSSL_free(p); };
    std::unique_ptr<unsigned char, decltype(release)> owner(text, release);
    if (!size) return std::string{};
    return std::string(reinterpret_cast<const char*>(text), size);
}

static result<byte_view> name_der(const X509_NAME* name)
{
    const unsigned char* encoded = nullptr;
    std::size_t length = 0;
    if (X509_NAME_get0_der(name, &encoded, &length) != 1) return failure("X509_NAME_get0_der");
    return std::as_bytes(std::span(encoded, length));
}

static result<distinguished_name> read_name(const X509_NAME* name)
{
    auto encoded = name_der(name);
    if (!encoded) return std::unexpected(encoded.error());
    std::vector<relative_distinguished_name> rdns;
    for (int i = 0; i < X509_NAME_entry_count(name); ++i) {
        auto entry = X509_NAME_get_entry(name, i);
        auto index = X509_NAME_ENTRY_set(entry);
        if (index == static_cast<int>(rdns.size())) rdns.emplace_back();
        if (index < 0 || index + 1 != static_cast<int>(rdns.size())) {
            return std::unexpected(error{certificate_errc::invalid_encoding, "X.500 RDN"});
        }
        auto id = oid(X509_NAME_ENTRY_get_object(entry));
        if (!id) return std::unexpected(id.error());
        auto& attr = rdns.back().emplace_back();
        attr.oid = std::move(*id);
        auto value = X509_NAME_ENTRY_get_data(entry);
        switch (ASN1_STRING_type(value)) {
        case V_ASN1_UTF8STRING:
        case V_ASN1_PRINTABLESTRING:
        case V_ASN1_IA5STRING:
        case V_ASN1_T61STRING:
        case V_ASN1_BMPSTRING:
        case V_ASN1_UNIVERSALSTRING:
        case V_ASN1_NUMERICSTRING:
        case V_ASN1_VISIBLESTRING: {
            auto text = utf8(value);
            if (!text) return std::unexpected(text.error());
            attr.text = std::move(*text);
            break;
        }
        }
    }
    return certificate_impl::make_name(*encoded, std::move(rdns));
}

static result<distinguished_name> decode_name(byte_view input)
{
    auto name = decode<d2i_X509_NAME, X509_NAME_free>(input);
    if (!name) return failure("d2i_X509_NAME");
    return read_name(name.get());
}

static result<std::chrono::sys_seconds> read_time(const ASN1_TIME* time)
{
    using namespace std::chrono;
    std::tm t{};
    if (ASN1_TIME_to_tm(time, &t) != 1) return failure("ASN1_TIME_to_tm");
    return sys_days(year{t.tm_year + 1900} / (t.tm_mon + 1) / t.tm_mday) +
        hours(t.tm_hour) + minutes(t.tm_min) + seconds(t.tm_sec);
}

struct openssl_certificate final : certificate_impl {
    using owner = std::unique_ptr<X509, decltype(&X509_free)>;
    openssl_certificate(provider_context ctx, certificate_limits limits, owner cert, bytes der)
        : certificate_impl(ctx, limits, openssl_backend), cert_(std::move(cert)), der_(std::move(der)) {}

    byte_view encoded() const noexcept override { return der_; }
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
    result<byte_view> encoded_name(bool for_issuer) const override
    {
        return name_der(for_issuer ? X509_get_issuer_name(cert_.get()) : X509_get_subject_name(cert_.get()));
    }
    result<distinguished_name> subject() const override { return read_name(X509_get_subject_name(cert_.get())); }
    result<distinguished_name> issuer() const override { return read_name(X509_get_issuer_name(cert_.get())); }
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

static result<bytes> encode_pkcs7(std::span<const certificate> certificates)
{
    std::unique_ptr<PKCS7, decltype(&PKCS7_free)> message(
        PKCS7_sign(nullptr, nullptr, nullptr, nullptr, PKCS7_PARTIAL | PKCS7_DETACHED), PKCS7_free);
    if (!message) return failure("PKCS7_sign", errc::provider_failure);
    for (const auto& cert : certificates) {
        auto native = static_cast<const openssl_certificate&>(backend::native(cert)).get();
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

static result<void> constraints(byte_view input, basic_constraints& value)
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

static result<void> usage(byte_view input, key_usage& value)
{
    auto bits = decode<d2i_ASN1_BIT_STRING, ASN1_BIT_STRING_free>(input);
    if (!bits) return failure("d2i_ASN1_BIT_STRING");
    return read_usage(ASN1_STRING_get0_data(bits.get()), ASN1_STRING_length(bits.get()), value);
}

static result<void> subject_id(byte_view input, subject_key_identifier& value)
{
    auto id = decode<d2i_ASN1_OCTET_STRING, ASN1_OCTET_STRING_free>(input);
    if (!id) return failure("d2i_ASN1_OCTET_STRING");
    value.key_identifier = contents(id.get());
    return {};
}

static result<void> authority_id(byte_view input, authority_key_identifier& value)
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

static result<void> purposes(byte_view input, enhanced_key_usage& value)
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

static result<void> alt_names(byte_view input, subject_alternative_name& value)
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

// X509_STORE is for trusted certificates, not arbitrary search candidates.
struct openssl_memory_store final : store_impl {
    explicit openssl_memory_store(provider_context ctx) : store_impl(ctx), entries_(ctx) {}

    result<void> add(const certificate& cert) override
    {
        auto present = entries_.contains(cert);
        if (!present) return std::unexpected(present.error());
        if (*present) return std::unexpected(error{store_errc::already_exists, "certificate_store::add"});
        return entries_.add(cert).transform([](std::size_t) {});
    }

    result<void> remove(const certificate& cert) override
    {
        return entries_.remove(cert);
    }

    result<void> copy_to(std::vector<certificate>& entries) const override
    {
        entries.assign(entries_.begin(), entries_.end());
        return {};
    }

private:
    certificate_collection entries_;
};

static result<store_ptr> open_memory(provider_context ctx)
{
    return std::make_unique<openssl_memory_store>(ctx);
}

const backend openssl_backend{decode_base64, encode_pem, encode_pkcs7, load_openssl, decode_name,
    constraints, usage, purposes, alt_names, subject_id, authority_id, open_memory};

}
