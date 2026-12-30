import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.file;
import ssc.x509.input;
import ssc.x509.pkcs12;
import ssc.crypto.keys;
import ssc.crypto.key_formats;

namespace ssc::x509 {

static result<void> check_password(std::string_view password)
{
    if (password.size() > 4096) return pkcs12::limit("PKCS#12 password");
    if (password.contains('\0')) return std::unexpected(error{errc::invalid_argument, "PKCS#12 password NUL"});
    return {};
}

static bool valid_limits(const pkcs12_loader_limits& limits)
{
    constexpr pkcs12_loader_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_certificates <= defaults.max_certificates &&
        limits.max_keys <= defaults.max_keys && limits.max_attributes <= defaults.max_attributes &&
        limits.max_safes <= defaults.max_safes && limits.max_depth <= defaults.max_depth &&
        limits.mac_iteration_limit <= defaults.mac_iteration_limit &&
        limits.individual_kdf_iteration_limit <= defaults.individual_kdf_iteration_limit &&
        limits.total_kdf_iteration_limit <= defaults.total_kdf_iteration_limit && detail::valid_limits(limits.per_certificate);
}

static result<std::size_t> find_identity(std::span<const certificate> certs, const crypto::detail::key_ptr& impl)
{
    auto algorithm = crypto::detail::rsa_scheme(impl->scheme) ? crypto::detail::rsa_oid : crypto::detail::ec_oid;
    std::optional<std::size_t> found;
    for (std::size_t i = 0; i < certs.size(); ++i) {
        auto candidate = certs[i].public_key();
        if (!candidate) return std::unexpected(candidate.error());
        if (candidate->algorithm() != algorithm) continue;
        auto matched = impl->matches(candidate->export_subject_public_key_info());
        if (!matched) return std::unexpected(matched.error());
        if (!*matched) continue;
        if (found) return std::unexpected(error{certificate_errc::ambiguous_identity, "PKCS#12 matching certificates"});
        found = i;
    }
    if (!found) return std::unexpected(error{crypto::key_errc::key_mismatch, "PKCS#12 identity"});
    return *found;
}

result<certificate_collection> certificate_loader::load_pkcs12(byte_view input, std::string_view password,
    pkcs12_loader_limits limits, crypto::key_export_policy policy)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pkcs12(*ctx, input, password, limits, policy);
}

result<certificate_collection> certificate_loader::load_pkcs12(const provider_context& ctx, byte_view input,
    std::string_view password, pkcs12_loader_limits limits, crypto::key_export_policy policy)
{
    if (!valid_limits(limits) || !crypto::detail::valid_policy(policy)) {
        return std::unexpected(error{errc::invalid_argument, "PKCS#12 options"});
    }
    if (input.size() > limits.max_input_bytes) return pkcs12::limit("PKCS#12 input");
    if (auto status = check_password(password); !status) return std::unexpected(status.error());
    auto archive = pkcs12::read(ctx, input, password, limits, policy);
    if (!archive) return std::unexpected(archive.error());
    auto key = crypto::detail::private_key_impl::retain(archive->key);
    auto& certs = archive->certificates;
    auto index = find_identity(certs, key);
    if (!index) return std::unexpected(index.error());
    auto& identity = certs[*index];
    if (key->scheme == crypto::signature_scheme::ecdsa_p256_sha256) {
        if (auto status = detail::check_ec_signing_usage(identity); !status) return std::unexpected(status.error());
    }
    // All entries came from public DER on this context; find_identity verified the unique key match.
    identity.key_ = std::move(key);
    certificate_collection result(ctx);
    result.entries_ = std::move(certs);
    return result;
}

result<certificate_collection> certificate_loader::load_pkcs12_file(const std::filesystem::path& path,
    std::string_view password, pkcs12_loader_limits limits, crypto::key_export_policy policy)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pkcs12_file(*ctx, path, password, limits, policy);
}

result<certificate_collection> certificate_loader::load_pkcs12_file(const provider_context& ctx,
    const std::filesystem::path& path, std::string_view password, pkcs12_loader_limits limits, crypto::key_export_policy policy)
{
    if (!valid_limits(limits) || !crypto::detail::valid_policy(policy)) {
        return std::unexpected(error{errc::invalid_argument, "PKCS#12 options"});
    }
    if (auto status = check_password(password); !status) return std::unexpected(status.error());
    auto source = detail::absolute_file(path);
    if (!source) return std::unexpected(source.error());
    auto file = detail::read_certificate_file<secure_buffer>(*source, limits.max_input_bytes);
    if (!file) return std::unexpected(file.error());
    auto certs = load_pkcs12(ctx, file->bytes(), password, limits, policy);
    if (!certs) return std::unexpected(certs.error());
    auto shared = std::make_shared<const std::filesystem::path>(std::move(*source));
    for (auto& cert : certs->entries_) cert.source_path_ = shared;
    return certs;
}

result<secure_buffer> certificate::export_pkcs12(std::string_view password) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate::export_pkcs12"});
    certificate_collection certs(impl_->context);
    if (auto added = certs.add(*this); !added) return std::unexpected(added.error());
    return certs.export_pkcs12(password);
}

result<secure_buffer> certificate_collection::export_pkcs12(std::string_view password) const
{
    if (auto status = check_password(password); !status) return std::unexpected(status.error());
    constexpr pkcs12_loader_limits limits;
    if (size() > limits.max_certificates) return pkcs12::limit("PKCS#12 certificates");
    const certificate* identity = nullptr;
    std::vector<certificate> extra;
    std::size_t remaining = limits.max_input_bytes;
    for (const auto& cert : entries_) {
        auto length = cert.raw_data().size();
        if (length > remaining || length > limits.per_certificate.max_der_bytes) return pkcs12::limit("PKCS#12 certificates");
        remaining -= length;
        if (!cert.has_private_key()) {
            extra.push_back(cert);
        } else if (identity) {
            return std::unexpected(error{certificate_errc::ambiguous_identity, "PKCS#12 export"});
        } else {
            identity = &cert;
        }
    }
    if (!identity) return std::unexpected(error{crypto::key_errc::key_not_found, "PKCS#12 export"});
    auto key = identity->get_private_key();
    if (!key) return std::unexpected(key.error());
    auto impl = crypto::detail::private_key_impl::retain(*key);
    if (impl->policy != crypto::key_export_policy::exportable) {
        return std::unexpected(error{crypto::key_errc::key_not_exportable, "PKCS#12 export"});
    }
    if (auto match = find_identity(entries_, impl); !match) return std::unexpected(match.error());
    const auto& backend = detail::backend_for(selected_provider());
    auto output = backend.export_pkcs12(*identity, *key, extra, password);
    if (!output) return std::unexpected(output.error());
    // Reject a native writer that silently omitted the key or substituted a legacy profile.
    auto checked = pkcs12::check_export(context_, output->bytes(), password, entries_);
    if (!checked) return std::unexpected(checked.error());
    return output;
}

}
