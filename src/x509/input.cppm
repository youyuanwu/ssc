export module ssc.x509.input;
import std;
import ssc.x509;
import ssc.x509.der;
import ssc.encoding.base64;

export namespace ssc::x509::detail {

inline constexpr std::string_view begin_pem = "-----BEGIN CERTIFICATE-----";
inline constexpr std::string_view end_pem = "-----END CERTIFICATE-----";

result<bytes> decode_certificate_base64(provider choice, std::string_view body, std::size_t size)
{
    bytes output(size + 2);
    auto status = encoding::decode_base64(choice, body, output, size);
    if (!status) return std::unexpected(status.error());
    output.resize(size);
    return output;
}

result<bytes> decode_pem(provider choice, std::string_view text, std::size_t maximum,
    std::string_view begin = begin_pem, std::string_view end = end_pem)
{
    using der::invalid;
    using encoding::whitespace;
    auto line = [&] {
        auto pos = text.find('\n');
        auto part = text.substr(0, pos);
        if (pos != text.npos && part.ends_with('\r')) part.remove_suffix(1);
        text.remove_prefix(pos == text.npos ? text.size() : pos + 1);
        return part;
    };
    while (text.starts_with('\n') || text.starts_with("\r\n")) line();
    if (line() != begin) return invalid("PEM header");
    const auto content = text;
    while (!text.empty()) {
        const auto offset = content.size() - text.size();
        auto part = line();
        if (part == end) {
            if (text.find_first_not_of(whitespace) != text.npos) return invalid("PEM ending");
            auto body = content.substr(0, offset);
            auto size = encoding::decoded_size(body);
            if (!size || !*size) return invalid("PEM base64");
            if (*size > maximum) return std::unexpected(error{errc::limit_exceeded, "DER size"});
            return decode_certificate_base64(choice, body, *size);
        }
        if (part.find_first_of(whitespace) != part.npos) return invalid("PEM base64");
    }
    return invalid("PEM footer");
}

bool valid_limits(const certificate_limits& limits)
{
    constexpr certificate_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_der_bytes <= defaults.max_der_bytes &&
        limits.max_depth <= defaults.max_depth && limits.max_elements <= defaults.max_elements;
}

result<void> check_collection_input(byte_view input, const certificate_collection_limits& limits)
{
    constexpr certificate_collection_limits defaults;
    if (limits.max_input_bytes > defaults.max_input_bytes || limits.max_certificates > defaults.max_certificates ||
        !valid_limits(limits.per_certificate)) {
        return std::unexpected(error{errc::invalid_argument, "certificate collection limits"});
    }
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate collection input"});
    }
    return {};
}

}
