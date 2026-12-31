import std;
import ssc.x509;
import ssc.x509.file;

namespace ssc::x509 {

namespace fs = std::filesystem;

static result<void> export_identity_file(const fs::path& path, auto encode)
{
    auto target = detail::identity_file_path(path);
    if (!target) return std::unexpected(target.error());
    auto name = path.filename();
    if (name.empty() || name == "." || name == "..") {
        return std::unexpected(error{errc::invalid_argument, "identity file path"});
    }

    auto encoded = encode();
    if (!encoded) return std::unexpected(encoded.error());
    std::array<std::byte, 16> id;
    if (auto status = random::fill(id); !status) return status;
    auto temporary = target->parent_path() / (".ssc-" + crypto::to_hex(id) + ".tmp");
    return detail::publish_identity_file(*target, temporary, encoded->bytes());
}

result<void> certificate::export_pkcs12_file(const fs::path& path, std::string_view password) const
{
    return export_identity_file(path, [&] { return export_pkcs12(password); });
}

result<void> certificate_collection::export_pkcs12_file(const fs::path& path, std::string_view password) const
{
    return export_identity_file(path, [&] { return export_pkcs12(password); });
}

result<void> certificate::export_encrypted_pem_file(const fs::path& path, byte_view password, int iterations) const
{
    return export_identity_file(path, [&]() -> result<secure_buffer> {
        auto key = get_private_key();
        if (!key) return std::unexpected(key.error());
        auto encrypted = key->export_encrypted_pkcs8_pem(password, iterations);
        if (!encrypted) return std::unexpected(encrypted.error());
        auto pem = export_pem();
        if (!pem) return std::unexpected(pem.error());
        pem->push_back('\n');
        auto size = pem->size() + encrypted->bytes().size();
        if (size > certificate_limits{}.max_input_bytes) return std::unexpected(error{errc::limit_exceeded, "combined PEM"});
        secure_buffer combined(size);
        auto next = std::ranges::copy(std::as_bytes(std::span(*pem)), combined.bytes().begin()).out;
        std::ranges::copy(encrypted->bytes(), next);
        return combined;
    });
}

}
