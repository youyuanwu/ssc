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
        if (input.size() > limits.max_der_bytes) return std::unexpected(error{errc::limit_exceeded, "DER size"});
        return load_der(ctx, bytes(input.begin(), input.end()), limits);
    }
    auto decoded = decode_pem(detail::backend_for(ctx.selected_provider()),
        {reinterpret_cast<const char*>(input.data()), input.size()}, limits.max_der_bytes);
    if (!decoded) return std::unexpected(decoded.error());
    return load_der(ctx, std::move(*decoded), limits);
}

result<certificate> certificate_loader::load_der(const provider_context& ctx, bytes input,
    certificate_limits limits)
{
    auto checked = der::check(input, limits);
    if (!checked) return std::unexpected(checked.error());
    auto impl = detail::backend_for(ctx.selected_provider()).load(ctx, limits, std::move(input));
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
    if (!input.empty() && input.front() == std::byte{0x30}) return load_der(ctx, std::move(input), limits);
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
result<distinguished_name> certificate::subject() const { return impl_->subject(); }
result<distinguished_name> certificate::issuer() const { return impl_->issuer(); }
result<bytes> certificate::serial_number() const { return impl_->serial_number(); }
result<std::chrono::sys_seconds> certificate::not_before() const { return impl_->not_before(); }
result<std::chrono::sys_seconds> certificate::not_after() const { return impl_->not_after(); }

result<extension_collection> certificate::extensions() const
{
    auto entries = impl_->extensions();
    if (!entries) return std::unexpected(entries.error());
    extension_collection collection;
    collection.entries_ = std::move(*entries);
    collection.limits_ = impl_->limits;
    collection.backend_ = &impl_->api;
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

result<std::string> certificate::export_pem() const { return impl_->api.encode_pem(impl_->encoded()); }

}
