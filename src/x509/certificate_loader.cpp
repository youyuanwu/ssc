import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.input;
import ssc.x509.backend;
import ssc.x509.file;

namespace ssc::x509 {

using der::invalid;

result<certificate> certificate_loader::load(const provider_context& ctx, byte_view input,
    certificate_limits limits)
{
    if (!detail::valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate input"});
    }
    if (input.empty()) return invalid("empty certificate");
    if (input.front() == std::byte{0x30}) {
        return load_der(ctx, input, limits);
    }
    auto decoded = detail::decode_pem(ctx.selected_provider(),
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
    if (!detail::valid_limits(limits)) {
        return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    }
    auto source = detail::absolute_file(path);
    if (!source) return std::unexpected(source.error());
    auto input = detail::read_certificate_file<bytes>(*source, limits.max_input_bytes);
    if (!input) return std::unexpected(input.error());
    auto content = detail::pem_file_content(*input);
    const bool der = !content.empty() && content.front() == std::byte{0x30};
    if (der && content.size() != input->size()) return invalid("BOM before DER");
    auto cert = der ? load_der(ctx, *input, limits, &*input) : load(ctx, content, limits);
    if (cert) cert->source_path_ = std::make_shared<const std::filesystem::path>(std::move(*source));
    return cert;
}

result<certificate> certificate_loader::load_file(const std::filesystem::path& path,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_file(*ctx, path, limits);
}

}
