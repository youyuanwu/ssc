import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.input;
import ssc.encoding.base64;

namespace ssc::x509 {

using der::invalid;

result<certificate_collection> certificate_loader::load_pem_bundle(byte_view input, certificate_collection_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem_bundle(*ctx, input, limits);
}

// PemEncoding.TryFind accepts one final UTF-16 code unit after a footer.
static bool valid_pem_suffix(std::string_view suffix)
{
    if (suffix.empty() || encoding::whitespace.contains(suffix.front())) return true;
    auto first = static_cast<unsigned char>(suffix.front());
    if (suffix.size() == 1) return first < 0x80;
    if (suffix.size() > 3 || (suffix[1] & 0xc0) != 0x80) return false;
    if (suffix.size() == 2) return first >= 0xc2 && first <= 0xdf;
    auto second = static_cast<unsigned char>(suffix[1]);
    return first >= 0xe0 && first <= 0xef && (suffix[2] & 0xc0) == 0x80 &&
        !(first == 0xe0 && second < 0xa0) && !(first == 0xed && second >= 0xa0);
}

result<certificate_collection> certificate_loader::load_pem_bundle(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits)
{
    return load_pem_bundle(ctx, input, limits, limits.max_input_bytes);
}

result<certificate_collection> certificate_loader::load_pem_bundle(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits, std::size_t remaining_der)
{
    auto checked = detail::check_collection_input(input, limits);
    if (!checked) return std::unexpected(checked.error());
    certificate_collection certificates(ctx);
    if (input.empty()) return certificates;
    std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
    std::size_t offset = 0;
    while (true) {
        auto start = text.find(detail::begin_pem, offset);
        if (start == text.npos) break;
        offset = start + detail::begin_pem.size();
        if (start && !encoding::whitespace.contains(text[start - 1])) continue;
        // A hyphen cannot occur in Base64. Stop there so a malformed block
        // cannot swallow a later valid one or cause repeated scans of the tail.
        auto end = text.find('-', offset);
        if (end == text.npos) break;
        if (!text.substr(end).starts_with(detail::end_pem)) continue;
        auto after = end + detail::end_pem.size();
        if (!valid_pem_suffix(text.substr(after))) continue;
        auto encoded = text.substr(offset, end - offset);
        offset = after;
        auto size = encoding::decoded_size(encoded);
        if (!size) continue; // Not a PEM block recognized by ImportFromPem.
        if (!*size) return invalid("empty certificate");
        if (after - start > limits.per_certificate.max_input_bytes ||
            certificates.size() == limits.max_certificates || *size > remaining_der ||
            *size > limits.per_certificate.max_der_bytes) {
            return std::unexpected(error{errc::limit_exceeded, "PEM certificate collection"});
        }
        remaining_der -= *size;
        auto decoded = detail::decode_certificate_base64(ctx.selected_provider(), encoded, *size);
        if (!decoded) return std::unexpected(decoded.error());
        auto cert = load_der(ctx, *decoded, limits.per_certificate, &*decoded);
        if (!cert) return std::unexpected(cert.error());
        if (auto added = certificates.add(*cert); !added) return std::unexpected(added.error());
    }
    return certificates;
}

result<void> certificate_collection::import_from_pem(std::string_view text, certificate_collection_limits limits)
{
    auto loaded = certificate_loader::load_pem_bundle(context_, std::as_bytes(std::span(text)), limits);
    if (!loaded) return std::unexpected(loaded.error());
    return add_range(*loaded);
}

result<std::string> certificate_collection::export_certificate_pems() const
{
    constexpr certificate_collection_limits limits;
    if (size() > limits.max_certificates) return std::unexpected(error{errc::limit_exceeded, "PEM certificate count"});
    std::string output;
    for (const auto& cert : entries_) {
        auto pem = cert.export_pem();
        if (!pem) return std::unexpected(pem.error());
        auto required = pem->size() + (output.empty() ? 0 : 1);
        if (required > limits.max_input_bytes - output.size()) {
            return std::unexpected(error{errc::limit_exceeded, "PEM collection size"});
        }
        if (!output.empty()) output += '\n';
        output += *pem;
    }
    return output;
}

}
