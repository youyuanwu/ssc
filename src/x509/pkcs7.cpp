import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.input;
import ssc.x509.backend;
import ssc.encoding.pem;

namespace ssc::x509 {

using der::invalid;

// Native bundle loaders also accept signed messages. Check the certificates-only
// envelope and pass original certificate slices to the bounded native loader.
static result<byte_view> pkcs7_certificates(byte_view input)
{
    using namespace std::string_view_literals;
    constexpr auto signed_data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"sv;
    constexpr auto data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"sv;
    auto matches = [](const std::optional<der::element>& item, unsigned tag, std::string_view value) {
        return item && item->tag == tag && std::ranges::equal(item->value, std::as_bytes(std::span(value)));
    };

    der::reader outer(input);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return invalid("PKCS7 framing");
    der::reader info(sequence->value);
    if (!matches(info.take(), 0x06, signed_data_oid)) return invalid("PKCS7 content type");
    auto wrapper = info.take();
    if (!wrapper || wrapper->tag != 0xa0 || !info.empty()) return invalid("PKCS7 content");
    der::reader content(wrapper->value);
    auto signed_data = content.take();
    if (!signed_data || signed_data->tag != 0x30 || !content.empty()) return invalid("PKCS7 SignedData");
    der::reader fields(signed_data->value);
    if (!matches(fields.take(), 0x02, "\x01"sv) || !matches(fields.take(), 0x31, {})) {
        return invalid("PKCS7 version or digest algorithms");
    }
    auto inner = fields.take();
    if (!inner || inner->tag != 0x30) return invalid("PKCS7 data");
    der::reader data(inner->value);
    if (!matches(data.take(), 0x06, data_oid)) return invalid("PKCS7 data type");
    // OpenSSL may emit an explicit empty OCTET STRING instead of detached data.
    if (!data.empty() && (!matches(data.take(), 0xa0, "\x04\x00"sv) || !data.empty())) {
        return invalid("PKCS7 encapsulated content");
    }
    byte_view certificates;
    auto next = fields.take();
    if (next && next->tag == 0xa0) {
        certificates = next->value;
        next = fields.take();
    }
    if (!matches(next, 0x31, {}) || !fields.empty()) return invalid("PKCS7 CRLs or signers");
    return certificates;
}

result<certificate_collection> certificate_loader::load_pkcs7(byte_view input, certificate_collection_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pkcs7(*ctx, input, limits);
}

result<certificate_collection> certificate_loader::load_pkcs7(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits)
{
    auto checked = detail::check_collection_input(input, limits);
    if (!checked) return std::unexpected(checked.error());
    if (input.empty()) return invalid("empty PKCS7");
    bytes decoded;
    if (input.front() != std::byte{0x30}) {
        std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
        auto der = detail::decode_pem(ctx.selected_provider(), text, limits.max_input_bytes,
            "-----BEGIN PKCS7-----", "-----END PKCS7-----");
        if (!der) return std::unexpected(der.error());
        decoded = std::move(*der);
        input = decoded;
    }
    auto body = pkcs7_certificates(input);
    if (!body) return std::unexpected(body.error());
    certificate_collection certificates(ctx);
    der::reader entries(*body);
    while (!entries.empty()) {
        auto entry = entries.take();
        if (!entry || entry->tag != 0x30) return invalid("PKCS7 certificate");
        if (certificates.size() == limits.max_certificates) {
            return std::unexpected(error{errc::limit_exceeded, "PKCS7 certificate collection"});
        }
        auto cert = load(ctx, entry->encoded, limits.per_certificate);
        if (!cert) return std::unexpected(cert.error());
        if (auto added = certificates.add(*cert); !added) return std::unexpected(added.error());
    }
    return certificates;
}

result<bytes> certificate_collection::export_pkcs7() const
{
    constexpr certificate_collection_limits limits;
    if (size() > limits.max_certificates) return std::unexpected(error{errc::limit_exceeded, "PKCS7 certificate count"});
    auto remaining = limits.max_input_bytes;
    for (const auto& cert : entries_) {
        if (cert.raw_data().size() > remaining) return std::unexpected(error{errc::limit_exceeded, "PKCS7 size"});
        remaining -= cert.raw_data().size();
    }
    auto encoded = detail::backend_for(selected_provider()).encode_pkcs7(entries_);
    if (!encoded) return std::unexpected(encoded.error());
    if (encoded->size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "PKCS7 size"});
    }
    // Both providers can emit an unsorted SET OF. Keep their envelope, but
    // write the original certificate encodings in DER lexicographic order.
    auto body = pkcs7_certificates(*encoded);
    if (!body || body->size() != limits.max_input_bytes - remaining) {
        return std::unexpected(error{errc::provider_failure, "PKCS7 certificate set"});
    }
    if (size() > 1) {
        std::vector<byte_view> sorted;
        sorted.reserve(size());
        for (const auto& cert : entries_) sorted.push_back(cert.raw_data());
        std::ranges::sort(sorted, [](byte_view a, byte_view b) { return std::ranges::lexicographical_compare(a, b); });
        auto cursor = encoded->data() + (body->data() - encoded->data());
        for (auto der : sorted) cursor = std::ranges::copy(der, cursor).out;
    }
    return encoded;
}

result<std::string> certificate_collection::export_pkcs7_pem() const
{
    auto encoded = export_pkcs7();
    if (!encoded) return std::unexpected(encoded.error());
    auto pem = encoding::encode_pem(selected_provider(), *encoded, "PKCS7");
    if (pem && pem->size() > certificate_collection_limits{}.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "PKCS7 PEM size"});
    }
    return pem;
}

}
