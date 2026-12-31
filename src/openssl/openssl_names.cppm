module ssc.x509.backend:openssl_names;
import std;
import ssc.native.openssl;
import :types;

using namespace ssc::native::openssl;

namespace ssc::x509::detail::openssl {

std::unexpected<error> failure(std::string_view operation,
    std::error_code code = certificate_errc::invalid_encoding)
{
    return std::unexpected(error{code, operation, error_source::openssl, ERR_peek_last_error()});
}

template<auto Encode, class T>
result<bytes> encode_der(const T* value)
{
    int size = Encode(value, nullptr);
    if (size <= 0) return failure("OpenSSL certificate encoding", errc::provider_failure);
    if (static_cast<std::size_t>(size) > certificate_limits{}.max_der_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "OpenSSL certificate encoding"});
    }
    bytes output(size);
    auto cursor = reinterpret_cast<unsigned char*>(output.data());
    if (Encode(value, &cursor) != size) return failure("OpenSSL certificate encoding", errc::provider_failure);
    return output;
}

template<auto Decode, auto Free>
auto decode(byte_view input)
{
    auto cursor = reinterpret_cast<const unsigned char*>(input.data());
    auto end = cursor + input.size();
    auto raw = Decode(nullptr, &cursor, static_cast<long>(input.size()));
    std::unique_ptr<std::remove_pointer_t<decltype(raw)>, decltype(Free)> owner(raw, Free);
    if (cursor != end) owner.reset();
    return owner;
}

result<std::string> oid(const ASN1_OBJECT* object)
{
    auto length = OBJ_obj2txt(nullptr, 0, object, 1);
    if (length <= 0) return failure("OBJ_obj2txt");
    std::string text(length, '\0');
    if (OBJ_obj2txt(text.data(), length + 1, object, 1) != length) return failure("OBJ_obj2txt");
    return text;
}

bytes contents(const ASN1_STRING* value)
{
    return copy_bytes(ASN1_STRING_get0_data(value), ASN1_STRING_length(value));
}

result<std::string> utf8(const ASN1_STRING* value)
{
    unsigned char* text = nullptr;
    int size = ASN1_STRING_to_UTF8(&text, value);
    if (size < 0) return failure("ASN1_STRING_to_UTF8");
    auto release = [](unsigned char* p) { OPENSSL_free(p); };
    std::unique_ptr<unsigned char, decltype(release)> owner(text, release);
    if (!size) return std::string{};
    return std::string(reinterpret_cast<const char*>(text), size);
}

result<byte_view> name_der(const X509_NAME* name)
{
    const unsigned char* encoded = nullptr;
    std::size_t length = 0;
    if (X509_NAME_get0_der(name, &encoded, &length) != 1) return failure("X509_NAME_get0_der");
    return std::as_bytes(std::span(encoded, length));
}

result<distinguished_name> read_name(const X509_NAME* name)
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

result<distinguished_name> decode_name(byte_view input)
{
    auto name = decode<d2i_X509_NAME, X509_NAME_free>(input);
    if (!name) return failure("d2i_X509_NAME");
    return read_name(name.get());
}

}
