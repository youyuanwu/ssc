import std;
import ssc.crypto;
import ssc.crypto.keys;
import ssc.crypto.key_formats;
import ssc.encoding.pem;

namespace ssc::crypto {

static result<void> check_password_size(byte_view password)
{
    if (password.size() > std::numeric_limits<int>::max()) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "PKCS#8 password"});
    }
    return {};
}

result<secure_buffer> private_key::export_encrypted_pkcs8(byte_view password, int iterations) const
{
    constexpr auto operation = "private_key::export_encrypted_pkcs8";
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, operation});
    if (impl_->policy != key_export_policy::exportable) {
        return std::unexpected(error{key_errc::key_not_exportable, operation});
    }
    if (iterations <= 0) return std::unexpected(error{ssc::errc::invalid_argument, "PBKDF2 iterations"});
    if (iterations > detail::max_iterations) return std::unexpected(error{ssc::errc::limit_exceeded, "PBKDF2 iterations"});
    auto checked = check_password_size(password);
    if (!checked) return std::unexpected(checked.error());
    return impl_->export_encrypted_pkcs8(password, iterations);
}

result<secure_buffer> private_key::export_encrypted_pkcs8_pem(byte_view password, int iterations) const
{
    auto der = export_encrypted_pkcs8(password, iterations);
    if (!der) return std::unexpected(der.error());
    return encoding::encode_private_pem(impl_->context.selected_provider(), der->bytes(), "ENCRYPTED PRIVATE KEY");
}

result<private_key> private_key::import_encrypted_pkcs8(byte_view password, byte_view input, key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return import_encrypted_pkcs8(ctx, password, input, policy); });
}

result<private_key> private_key::import_encrypted_pkcs8(const provider_context& ctx, byte_view password,
    byte_view input, key_export_policy policy)
{
    if (!detail::valid_policy(policy)) return std::unexpected(error{ssc::errc::invalid_argument, "key export policy"});
    auto checked = check_password_size(password);
    if (!checked) return std::unexpected(checked.error());
    auto parsed = detail::inspect_encrypted_key(input);
    if (!parsed) return std::unexpected(parsed.error());
    auto plain = detail::decrypt_pbes2(ctx, password, *parsed);
    if (!plain && plain.error().code == key_errc::key_decryption_failed) return detail::decryption_failed();
    if (!plain) return std::unexpected(plain.error());
    auto key = import_unencrypted_der(ctx, private_key_format::pkcs8, plain->bytes(), policy);
    if (!key && key.error().code != ssc::errc::provider_failure) return detail::decryption_failed();
    return key;
}

}
