import std;
import ssc.crypto;
import ssc.crypto.keys;
import ssc.crypto.key_formats;
#ifdef SSC_ENABLE_CNG
import ssc.crypto.windows;
#endif
#ifdef SSC_ENABLE_OPENSSL
import ssc.crypto.openssl;
#endif
import ssc.encoding.pem;

namespace ssc::crypto {

std::error_code make_error_code(key_errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.crypto.key"; }
        std::string message(int value) const override
        {
            switch (static_cast<key_errc>(value)) {
            case key_errc::invalid_key_size: return "Unsupported key size";
            case key_errc::unsupported_curve: return "Unsupported elliptic curve";
            case key_errc::invalid_signature_scheme: return "Invalid signature scheme";
            case key_errc::incompatible_key: return "Incompatible key algorithm or usage";
            case key_errc::key_not_found: return "Private key not found";
            case key_errc::key_already_present: return "Private key already present";
            case key_errc::key_mismatch: return "Private key does not match the expected public key";
            case key_errc::invalid_key_encoding: return "Invalid private key encoding";
            case key_errc::key_not_exportable: return "Private key export is not permitted";
            case key_errc::key_decryption_failed: return "Incorrect password or invalid encrypted private key";
            case key_errc::key_in_use: return "Private key is still shared";
            }
            return "Unknown SSC key error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

private_key::private_key(detail::key_ptr impl) : impl_(std::move(impl)) {}
private_key::private_key(private_key&&) noexcept = default;
private_key& private_key::operator=(private_key&&) noexcept = default;
private_key::~private_key() = default;

result<private_key> private_key::generate(const provider_context& ctx, signature_scheme scheme, unsigned bits,
    key_export_policy policy)
{
    if (!detail::valid_policy(policy)) return std::unexpected(error{ssc::errc::invalid_argument, "key export policy"});
    auto wrap = [](detail::key_ptr key) { return private_key(std::move(key)); };
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::generate_cng_key(ctx, scheme, bits, policy).transform(wrap);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::generate_openssl_key(ctx, scheme, bits, policy).transform(wrap);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "private_key::generate"});
    }
}

result<private_key> private_key::generate_rsa(unsigned bits, key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return generate_rsa(ctx, bits, policy); });
}

result<private_key> private_key::generate_rsa(const provider_context& ctx, unsigned bits, key_export_policy policy)
{
    if (!detail::supported_rsa_bits(bits)) {
        return std::unexpected(error{key_errc::invalid_key_size, "private_key::generate_rsa"});
    }
    return generate(ctx, signature_scheme::rsa_pss_sha256, bits, policy);
}

result<private_key> private_key::generate_ec(ec_curve curve, key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return generate_ec(ctx, curve, policy); });
}

result<private_key> private_key::generate_ec(const provider_context& ctx, ec_curve curve, key_export_policy policy)
{
    if (curve != ec_curve::nist_p256) {
        return std::unexpected(error{key_errc::unsupported_curve, "private_key::generate_ec"});
    }
    return generate(ctx, signature_scheme::ecdsa_p256_sha256, 256, policy);
}

static result<private_key> persisted_key(const provider_context& ctx, key_storage_location location,
    std::string_view name, std::optional<signature_scheme> create, unsigned bits)
{
    constexpr auto operation = "persisted key";
    if (name.size() > detail::max_key_name_bytes) return std::unexpected(error{ssc::errc::limit_exceeded, operation});
    if ((location != key_storage_location::current_user && location != key_storage_location::local_machine) ||
        name.empty() || name.find('\0') != std::string_view::npos) {
        return std::unexpected(error{ssc::errc::invalid_argument, operation});
    }
#ifdef SSC_ENABLE_CNG
    if (ctx.selected_provider() == provider::cng) {
        return detail::persisted_ncrypt_key(ctx, location, name, create, bits);
    }
#endif
    return std::unexpected(error{ssc::errc::not_supported, operation});
}

result<private_key> private_key::create_persisted_rsa(const provider_context& ctx,
    key_storage_location location, std::string_view name, unsigned bits)
{
    if (!detail::supported_rsa_bits(bits)) {
        return std::unexpected(error{key_errc::invalid_key_size, "private_key::create_persisted_rsa"});
    }
    return persisted_key(ctx, location, name, signature_scheme::rsa_pss_sha256, bits);
}

result<private_key> private_key::create_persisted_ec(const provider_context& ctx,
    key_storage_location location, std::string_view name, ec_curve curve)
{
    if (curve != ec_curve::nist_p256) {
        return std::unexpected(error{key_errc::unsupported_curve, "private_key::create_persisted_ec"});
    }
    return persisted_key(ctx, location, name, signature_scheme::ecdsa_p256_sha256, 256);
}

result<private_key> private_key::open_persisted(const provider_context& ctx,
    key_storage_location location, std::string_view name)
{
    return persisted_key(ctx, location, name, std::nullopt, 0);
}

result<void> private_key::delete_persisted()
{
    constexpr auto operation = "private_key::delete_persisted";
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, operation});
#ifdef SSC_ENABLE_CNG
    if (manages_storage_ && impl_->context.selected_provider() == provider::cng) {
        if (impl_.use_count() != 1) return std::unexpected(error{key_errc::key_in_use, operation});
        auto deleted = detail::delete_ncrypt_key(*this);
        if (deleted) impl_.reset();
        return deleted;
    }
#endif
    return std::unexpected(error{ssc::errc::not_supported, operation});
}

result<secure_buffer> private_key::export_unencrypted_pkcs8() const
{
    constexpr auto operation = "private_key::export_unencrypted_pkcs8";
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, operation});
    if (impl_->policy != key_export_policy::exportable) {
        return std::unexpected(error{key_errc::key_not_exportable, operation});
    }
    return impl_->export_pkcs8();
}

result<secure_buffer> private_key::export_unencrypted_pkcs8_pem() const
{
    auto der = export_unencrypted_pkcs8();
    if (!der) return std::unexpected(der.error());
    return encoding::encode_private_pem(impl_->context.selected_provider(), der->bytes(), "PRIVATE KEY");
}

result<crypto::public_key> private_key::public_key() const
{
    struct generated_public_key final : detail::public_key_impl {
        generated_public_key(const detail::private_key_impl& key, bytes encoded)
            : public_key_impl(key.context, detail::rsa_scheme(key.scheme)
                ? detail::rsa_oid : detail::ec_oid, encoded), der(std::move(encoded)), bits(key.bits) {}
        result<unsigned> key_size() const override { return bits; }
        bytes der;
        unsigned bits;
    };

    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "private_key::public_key"});
    auto spki = impl_->export_spki();
    if (!spki) return std::unexpected(spki.error());
    return generated_public_key::wrap(std::make_shared<generated_public_key>(*impl_, std::move(*spki)));
}

result<bytes> private_key::sign(signature_scheme scheme, byte_view data) const
{
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "private_key::sign"});
    if (auto status = impl_->check_scheme(scheme, "private_key::sign"); !status) return std::unexpected(status.error());
    auto digest = hash(impl_->context, hash_algorithm::sha256, data);
    if (!digest) return std::unexpected(digest.error());
    return impl_->sign_hash(scheme, digest->value);
}

}
