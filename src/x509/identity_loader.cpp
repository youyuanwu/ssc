import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.input;
import ssc.x509.file;
import ssc.encoding.pem;
import ssc.crypto.key_formats;

namespace ssc::x509 {

using der::invalid;

result<certificate> certificate_loader::load_pem(std::string_view cert_pem, std::string_view key_pem,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem(*ctx, cert_pem, key_pem, limits);
}

static result<certificate> load_identity(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, std::optional<byte_view> password, certificate_limits limits)
{
    auto input = std::as_bytes(std::span(cert_pem));
    if (!input.empty() && input.front() == std::byte{0x30}) return invalid("expected certificate PEM");
    auto cert = certificate_loader::load(ctx, input, limits);
    if (!cert) return std::unexpected(cert.error());
    auto key = password ? crypto::private_key::import_from_encrypted_pem(ctx, key_pem, *password)
                        : crypto::private_key::import_from_pem(ctx, key_pem);
    if (!key) return std::unexpected(key.error());
    return cert->copy_with_private_key(*key);
}

result<certificate> certificate_loader::load_pem(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, certificate_limits limits)
{
    return load_identity(ctx, cert_pem, key_pem, std::nullopt, limits);
}

result<certificate> certificate_loader::load_encrypted_pem(std::string_view cert_pem, std::string_view key_pem,
    byte_view password, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_encrypted_pem(*ctx, cert_pem, key_pem, password, limits);
}

result<certificate> certificate_loader::load_encrypted_pem(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, byte_view password, certificate_limits limits)
{
    return load_identity(ctx, cert_pem, key_pem, password, limits);
}

result<certificate> certificate_loader::load_combined_pem(std::string_view pem, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_combined_pem(*ctx, pem, limits);
}

static result<certificate> load_combined_identity(const provider_context& ctx, std::string_view pem,
    std::optional<byte_view> password, certificate_limits limits)
{
    if (!detail::valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    if (pem.size() > limits.max_input_bytes) return std::unexpected(error{errc::limit_exceeded, "combined PEM"});
    constexpr std::string_view begin = "-----BEGIN ";
    pem = encoding::trim_pem(pem);
    if (!pem.starts_with(begin)) return invalid("combined PEM header");
    auto second = pem.find(begin, begin.size());
    if (second == pem.npos || pem[second - 1] != '\n' || pem.find(begin, second + begin.size()) != pem.npos) {
        return invalid("expected two PEM blocks");
    }
    auto cert = encoding::trim_pem(pem.substr(0, second));
    auto key = pem.substr(second);
    if (key.starts_with(detail::begin_pem)) std::swap(cert, key);
    if (!cert.starts_with(detail::begin_pem) || key.starts_with(detail::begin_pem)) return invalid("expected one certificate");
    return load_identity(ctx, cert, key, password, limits);
}

result<certificate> certificate_loader::load_combined_pem(const provider_context& ctx, std::string_view pem,
    certificate_limits limits)
{
    return load_combined_identity(ctx, pem, std::nullopt, limits);
}

result<certificate> certificate_loader::load_combined_encrypted_pem(std::string_view pem,
    byte_view password, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_combined_encrypted_pem(*ctx, pem, password, limits);
}

result<certificate> certificate_loader::load_combined_encrypted_pem(const provider_context& ctx,
    std::string_view pem, byte_view password, certificate_limits limits)
{
    return load_combined_identity(ctx, pem, password, limits);
}

static std::string_view pem_file_text(const secure_buffer& file)
{
    auto content = detail::pem_file_content(file.bytes());
    if (content.empty()) return {};
    return {reinterpret_cast<const char*>(content.data()), content.size()};
}

result<certificate> certificate_loader::load_identity_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, const std::optional<std::filesystem::path>& key_path,
    std::optional<byte_view> password, certificate_limits limits)
{
    if (!detail::valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    auto source = detail::absolute_file(cert_path);
    if (!source) return std::unexpected(source.error());
    auto file = detail::read_certificate_file<secure_buffer>(*source, limits.max_input_bytes);
    if (!file) return std::unexpected(file.error());
    auto text = pem_file_text(*file);
    auto read = [&]() -> result<certificate> {
        if (!key_path) return load_combined_identity(ctx, text, password, limits);
        auto path = detail::absolute_file(*key_path);
        if (!path) return std::unexpected(path.error());
        std::error_code ec;
        if (*path == *source || std::filesystem::equivalent(*source, *path, ec)) {
            return load_combined_identity(ctx, text, password, limits);
        }
        if (ec) return std::unexpected(error{errc::io_error, "compare PEM file paths"});
        auto key = detail::read_certificate_file<secure_buffer>(*path, crypto::detail::max_key_pem);
        if (!key) return std::unexpected(key.error());
        return load_identity(ctx, text, pem_file_text(*key), password, limits);
    };
    auto cert = read();
    if (cert) cert->source_path_ = std::make_shared<const std::filesystem::path>(std::move(*source));
    return cert;
}

result<certificate> certificate_loader::load_pem_file(const std::filesystem::path& cert_path,
    const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem_file(*ctx, cert_path, key_path, limits);
}

result<certificate> certificate_loader::load_pem_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    return load_identity_file(ctx, cert_path, key_path, std::nullopt, limits);
}

result<certificate> certificate_loader::load_encrypted_pem_file(const std::filesystem::path& cert_path,
    byte_view password, const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_encrypted_pem_file(*ctx, cert_path, password, key_path, limits);
}

result<certificate> certificate_loader::load_encrypted_pem_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, byte_view password, const std::optional<std::filesystem::path>& key_path,
    certificate_limits limits)
{
    return load_identity_file(ctx, cert_path, key_path, password, limits);
}

}
