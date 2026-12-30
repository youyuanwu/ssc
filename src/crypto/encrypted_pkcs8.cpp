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
import ssc.encoding.der;
import ssc.encoding.pem;

namespace ssc::crypto {

using detail::equals;
using detail::invalid_key;
using detail::max_key_der;

static constexpr int max_iterations = 1'000'000;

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
    if (iterations > max_iterations) return std::unexpected(error{ssc::errc::limit_exceeded, "PBKDF2 iterations"});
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

static result<byte_view> algorithm_parameters(asn1::reader& fields, std::string_view expected, unsigned tag)
{
    auto algorithm = fields.take();
    if (!algorithm || algorithm->tag != 0x30) return invalid_key("PKCS#8 AlgorithmIdentifier");
    asn1::reader id(algorithm->value);
    auto oid = id.take();
    if (!oid || oid->tag != 6 || oid->value.empty()) return invalid_key("PKCS#8 algorithm OID");
    if (!equals(oid->value, expected)) return std::unexpected(error{ssc::errc::not_supported, "PKCS#8 encryption profile"});
    if (tag == 5 && id.empty()) return byte_view{};
    auto parameters = id.take();
    if (!parameters || parameters->tag != tag || !id.empty()) return invalid_key("PKCS#8 algorithm parameters");
    return parameters->value;
}

static result<detail::encrypted_key_input> inspect_encrypted_key(byte_view input)
{
    asn1::reader outer(input);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return invalid_key("encrypted PKCS#8 DER");
    asn1::reader fields(sequence->value);
    auto params = algorithm_parameters(fields, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d", 0x30);
    if (!params) return std::unexpected(params.error());
    auto ciphertext = fields.take();
    if (!ciphertext || ciphertext->tag != 4 || ciphertext->value.empty() ||
        ciphertext->value.size() % 16 || !fields.empty()) return invalid_key("PKCS#8 ciphertext");

    asn1::reader pbes2(*params);
    auto kdf = algorithm_parameters(pbes2, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c", 0x30);
    if (!kdf) return std::unexpected(kdf.error());
    auto iv = algorithm_parameters(pbes2, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a", 4);
    if (!iv) return std::unexpected(iv.error());
    if (iv->size() != 16 || !pbes2.empty()) return invalid_key("AES-256-CBC parameters");

    asn1::reader pbkdf2(*kdf);
    auto salt = pbkdf2.take();
    if (!salt || salt->tag != 4 || salt->value.size() < 8) return invalid_key("PBKDF2 salt");
    auto count = pbkdf2.take();
    if (!count || count->tag != 2 || count->value.empty() || count->value.front() >= std::byte{0x80} ||
        (count->value.front() == std::byte{} && (count->value.size() == 1 || count->value[1] < std::byte{0x80}))) {
        return invalid_key("PBKDF2 iterations");
    }
    int iterations = 0;
    for (auto b : count->value) {
        iterations = iterations * 256 + static_cast<int>(asn1::octet(b));
        if (iterations > max_iterations) return std::unexpected(error{ssc::errc::limit_exceeded, "PBKDF2 iterations"});
    }
    auto optional = pbkdf2;
    if (auto length = optional.take(); length && length->tag == 2) {
        if (!equals(length->value, "\x20")) return invalid_key("PBKDF2 key length");
        pbkdf2 = optional;
    }
    // The omitted PRF defaults to HMAC-SHA1, outside the supported profile.
    if (pbkdf2.empty()) return std::unexpected(error{ssc::errc::not_supported, "PBKDF2 default PRF"});
    auto prf = algorithm_parameters(pbkdf2, "\x2a\x86\x48\x86\xf7\x0d\x02\x09", 5);
    if (!prf) return std::unexpected(prf.error());
    if (!prf->empty() || !pbkdf2.empty()) return invalid_key("PBKDF2 parameters");
    return detail::encrypted_key_input{salt->value, iterations, *iv, ciphertext->value};
}

result<private_key> private_key::import_encrypted_pkcs8(byte_view password, byte_view input, key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return import_encrypted_pkcs8(ctx, password, input, policy); });
}

result<private_key> private_key::import_encrypted_pkcs8(const provider_context& ctx, byte_view password,
    byte_view input, key_export_policy policy)
{
    if (!detail::valid_policy(policy)) return std::unexpected(error{ssc::errc::invalid_argument, "key export policy"});
    if (input.size() > max_key_der) return std::unexpected(error{ssc::errc::limit_exceeded, "encrypted PKCS#8 DER"});
    auto checked = check_password_size(password);
    if (!checked) return std::unexpected(checked.error());
    auto parsed = inspect_encrypted_key(input);
    if (!parsed) return std::unexpected(parsed.error());
    auto decrypt = [&]() -> result<secure_buffer> {
        switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
        case provider::cng: return detail::decrypt_cng_key(password, *parsed);
#endif
#ifdef SSC_ENABLE_OPENSSL
        case provider::openssl: return detail::decrypt_openssl_key(password, *parsed);
#endif
        default: return std::unexpected(error{ssc::errc::not_supported, "decrypt PKCS#8"});
        }
    };
    auto plain = decrypt();
    if (!plain && plain.error().code == key_errc::key_decryption_failed) return detail::decryption_failed();
    if (!plain) return std::unexpected(plain.error());
    auto key = import_unencrypted_der(ctx, private_key_format::pkcs8, plain->bytes(), policy);
    if (!key && key.error().code != ssc::errc::provider_failure) return detail::decryption_failed();
    return key;
}

}
