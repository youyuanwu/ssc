#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;
#else
#include <ssc/x509.hpp>
#include "der.hpp"
#include "x509_backend.hpp"
#include <algorithm>
#include <array>
#include <fstream>
#endif

namespace ssc::x509 {

using der::invalid;

std::error_code make_error_code(certificate_errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.x509.certificate"; }
        std::string message(int value) const override
        {
            switch (static_cast<certificate_errc>(value)) {
            case certificate_errc::invalid_encoding: return "Invalid certificate encoding";
            case certificate_errc::invalid_extension: return "Invalid certificate extension";
            case certificate_errc::duplicate_extension: return "Duplicate certificate extension";
            }
            return "Unknown SSC certificate error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

static constexpr std::string_view begin_pem = "-----BEGIN CERTIFICATE-----";
static constexpr std::string_view end_pem = "-----END CERTIFICATE-----";

static result<bytes> decode_pem(const detail::backend& api, std::string_view text, std::size_t maximum)
{
    auto line = [&] {
        auto pos = text.find('\n');
        auto part = text.substr(0, pos);
        if (pos != text.npos && part.ends_with('\r')) part.remove_suffix(1);
        text.remove_prefix(pos == text.npos ? text.size() : pos + 1);
        return part;
    };
    while (text.starts_with('\n') || text.starts_with("\r\n")) line();
    if (line() != begin_pem) return invalid("PEM header");
    std::string body;
    while (!text.empty()) {
        auto part = line();
        if (part == end_pem) {
            if (body.empty() || body.size() % 4 || text.find_first_not_of(" \t\r\n") != text.npos) {
                return invalid("PEM ending");
            }
            constexpr std::string_view alphabet =
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            const auto padding = body.ends_with("==") ? 2u : body.ends_with('=') ? 1u : 0u;
            auto digits = std::string_view(body).substr(0, body.size() - padding);
            // Native Base64 decoders may ignore nonzero unused bits in the last digit.
            if (digits.find_first_not_of(alphabet) != digits.npos ||
                (alphabet.find(digits.back()) & ((1u << (padding * 2)) - 1))) {
                return invalid("PEM base64");
            }
            auto size = body.size() / 4 * 3 - padding;
            if (size > maximum) return std::unexpected(error{errc::limit_exceeded, "DER size"});
            return api.decode_base64(body, size);
        }
        body += part;
    }
    return invalid("PEM footer");
}

static bool valid_limits(const certificate_limits& limits)
{
    constexpr certificate_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_der_bytes <= defaults.max_der_bytes &&
        limits.max_depth <= defaults.max_depth && limits.max_elements <= defaults.max_elements;
}

result<certificate> certificate_loader::load(const provider_context& ctx, byte_view input,
    certificate_limits limits)
{
    if (!valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate input"});
    }
    if (input.empty()) return invalid("empty certificate");
    if (input.front() == std::byte{0x30}) {
        return load_der(ctx, input, limits);
    }
    auto decoded = decode_pem(detail::backend_for(ctx.selected_provider()),
        {reinterpret_cast<const char*>(input.data()), input.size()}, limits.max_der_bytes);
    if (!decoded) return std::unexpected(decoded.error());
    return load_der(ctx, *decoded, limits, &*decoded);
}

result<certificate> certificate_loader::load_der(const provider_context& ctx, byte_view input,
    certificate_limits limits, bytes* storage)
{
    auto checked = der::check(input, limits);
    if (!checked) return std::unexpected(checked.error());
    auto impl = detail::backend_for(ctx.selected_provider()).load(ctx, limits, input, storage);
    if (!impl) return std::unexpected(impl.error());
    return certificate(std::move(*impl));
}

result<certificate> certificate_loader::load(byte_view input, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load(*ctx, input, limits);
}

result<certificate> certificate_loader::load_file(const provider_context& ctx,
    const std::filesystem::path& path, certificate_limits limits)
{
    if (!valid_limits(limits)) {
        return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream) return std::unexpected(error{errc::io_error, "open certificate"});
    bytes input;
    std::array<std::byte, 8192> chunk;
    auto maximum = limits.max_input_bytes;
    do {
        auto count = std::min(chunk.size(), maximum - input.size() + 1);
        stream.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(count));
        if (stream.bad() || (stream.fail() && !stream.eof())) {
            return std::unexpected(error{errc::io_error, "read certificate"});
        }
        if (static_cast<std::size_t>(stream.gcount()) > maximum - input.size()) {
            return std::unexpected(error{errc::limit_exceeded, "certificate input"});
        }
        input.insert(input.end(), chunk.begin(), chunk.begin() + stream.gcount());
    } while (!stream.eof());
    if (!input.empty() && input.front() == std::byte{0x30}) return load_der(ctx, input, limits, &input);
    return load(ctx, input, limits);
}

result<certificate> certificate_loader::load_file(const std::filesystem::path& path,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_file(*ctx, path, limits);
}

provider certificate::selected_provider() const noexcept { return impl_->context.selected_provider(); }
unsigned certificate::version() const noexcept { return impl_->version(); }
result<std::string> certificate::signature_algorithm() const { return impl_->signature_algorithm(); }
result<distinguished_name> certificate::subject_name() const { return impl_->subject(); }
result<distinguished_name> certificate::issuer_name() const { return impl_->issuer(); }
result<std::string> certificate::subject() const { return subject_name().transform(&distinguished_name::format); }
result<std::string> certificate::issuer() const { return issuer_name().transform(&distinguished_name::format); }
result<bytes> certificate::normalized_serial_number() const { return impl_->serial_number(); }

result<bytes> certificate::serial_number_bytes() const
{
    auto serial = normalized_serial_number();
    if (!serial) return std::unexpected(serial.error());
    if (!serial->empty() && (der::octet(serial->front()) & 0x80)) serial->insert(serial->begin(), std::byte{});
    return serial;
}

result<std::string> certificate::serial_number() const
{
    return serial_number_bytes().transform(crypto::to_hex);
}

result<std::string> certificate::get_name_info(name_type type, bool for_issuer) const
{
    if (type != name_type::simple_name && type != name_type::dns_name &&
        type != name_type::email_name && type != name_type::url_name) {
        return std::unexpected(error{errc::invalid_argument, "get_name_info"});
    }
    if (type != name_type::simple_name) {
        auto alt = decoder().get<subject_alternative_name>(
            find_extension(for_issuer ? "2.5.29.18" : subject_alternative_name::oid));
        if (!alt) return std::unexpected(alt.error());
        if (*alt) {
            auto& names = (**alt).value;
            auto& values = type == name_type::dns_name ? names.dns_names :
                type == name_type::email_name ? names.emails : names.uris;
            if (!values.empty()) return std::move(values.front());
        }
        if (type == name_type::url_name) return std::string{};
    }
    if (type == name_type::email_name) return impl_->attribute("1.2.840.113549.1.9.1", for_issuer);
    if (type == name_type::dns_name) return impl_->attribute("2.5.4.3", for_issuer);
    for (auto oid : {"2.5.4.3", "2.5.4.11", "2.5.4.10", "1.2.840.113549.1.9.1"}) {
        auto value = impl_->attribute(oid, for_issuer);
        if (!value || !value->empty()) return value;
    }
    return std::string{};
}

result<std::chrono::sys_seconds> certificate::not_before() const { return impl_->not_before(); }
result<std::chrono::sys_seconds> certificate::not_after() const { return impl_->not_after(); }

extension_collection::decoder certificate::decoder() const noexcept
{
    return {impl_->limits, &impl_->api};
}

result<std::optional<extension>> certificate::find_extension(std::string_view oid) const
{
    if (!extension_collection::valid_oid(oid)) return std::unexpected(error{errc::invalid_argument, "extension OID"});
    return impl_->find_extension(std::string(oid));
}

result<extension_collection> certificate::extensions() const
{
    auto entries = impl_->extensions();
    if (!entries) return std::unexpected(entries.error());
    extension_collection collection;
    collection.entries_ = std::move(*entries);
    collection.decoder_ = decoder();
    return collection;
}

result<crypto::digest> certificate::fingerprint(crypto::hash_algorithm algorithm) const
{
    return crypto::hash(impl_->context, algorithm, impl_->encoded());
}

bytes certificate::export_der() const
{
    auto data = impl_->encoded();
    return bytes(data.begin(), data.end());
}

result<std::string> certificate::fingerprint_hex(crypto::hash_algorithm algorithm) const
{
    return fingerprint(algorithm).transform([](const crypto::digest& digest) { return crypto::to_hex(digest.value); });
}

byte_view certificate::raw_data() const & noexcept { return impl_->encoded(); }

result<std::string> certificate::export_pem() const
{
    auto pem = impl_->api.encode_pem(impl_->encoded());
    if (pem && pem->ends_with('\n')) pem->pop_back();
    return pem;
}

}
