#ifdef SSC_BUILD_MODULES
import std;
import ssc.crypto;
import ssc.crypto.backend;
#else
#include "backend.hpp"
#include <algorithm>
#include <limits>
#include <optional>
#include <utility>
#endif

#include "base64.hpp"
#include "der_reader.hpp"

namespace ssc::crypto {

result<void> detail::decode_base64(provider choice, std::string_view text, std::span<std::byte> output,
    std::size_t size)
{
    // OpenSSL before 3.5 can write the last group's padding bytes.
    if (output.size() < size + 2) {
        return std::unexpected(error{ssc::errc::invalid_argument, "Base64 size"});
    }
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return cng_decode_base64(text, output, size);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return openssl_decode_base64(text, output, size);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "Base64 decoder"});
    }
}

static constexpr std::size_t max_key_der = 16 * 1024;
static constexpr std::size_t max_key_pem = 32 * 1024;
static constexpr int max_iterations = 1'000'000;

static std::unexpected<error> invalid_key(std::string_view operation)
{
    return std::unexpected(error{key_errc::invalid_key_encoding, operation});
}

static bool equals(byte_view encoded, std::string_view expected)
{
    return std::ranges::equal(encoded, std::as_bytes(std::span(expected)));
}

static bool version(asn1::reader& fields, unsigned expected)
{
    auto v = fields.take();
    return v && v->tag == 2 && v->value.size() == 1 && asn1::octet(v->value.front()) == expected;
}

static constexpr std::string_view p256 = "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07";

// Only admit the fixed, single-key structures supported by both providers.
// In particular, native decoders can accept another format or a trailing object.
static result<detail::key_input> inspect_key(private_key_format format, byte_view input)
{
    asn1::reader outer(input);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return invalid_key("private key DER");
    asn1::reader fields(sequence->value);
    const auto requested = format;
    const bool wrapped = format == private_key_format::pkcs8;
    if (wrapped) {
        if (!version(fields, 0)) return invalid_key("PKCS#8 version");
        auto algorithm = fields.take();
        auto key = fields.take();
        if (!algorithm || algorithm->tag != 0x30 || !key || key->tag != 4) {
            return invalid_key("PKCS#8 fields");
        }
        asn1::reader id(algorithm->value);
        auto oid = id.take();
        if (!oid || oid->tag != 6) return invalid_key("PKCS#8 algorithm");
        if (equals(oid->value, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")) {
            format = private_key_format::rsa_pkcs1;
            if (!id.empty()) {
                auto params = id.take();
                if (!params || params->tag != 5 || !params->value.empty()) return invalid_key("RSA parameters");
            }
        } else if (equals(oid->value, "\x2a\x86\x48\xce\x3d\x02\x01")) {
            format = private_key_format::ec_sec1;
            auto curve = id.take();
            if (!curve || !equals(curve->encoded, p256)) {
                return std::unexpected(error{key_errc::unsupported_curve, "PKCS#8 curve"});
            }
        } else {
            return std::unexpected(error{key_errc::incompatible_key, "PKCS#8 algorithm"});
        }
        if (!id.empty()) return invalid_key("PKCS#8 parameters");
        if (!fields.empty()) {
            // .NET's Windows ECDsa exporter includes a single digitalSignature KeyUsage attribute.
            using namespace std::string_view_literals;
            constexpr auto signing_usage = "\x30\x0b\x06\x03\x55\x1d\x0f\x31\x04\x03\x02\x00\x80"sv;
            auto attributes = fields.take();
            if (format != private_key_format::ec_sec1 || !attributes || attributes->tag != 0xa0 ||
                !equals(attributes->value, signing_usage) || !fields.empty()) return invalid_key("PKCS#8 attributes");
        }
        asn1::reader payload(key->value);
        auto value = payload.take();
        if (!value || value->tag != 0x30 || !payload.empty()) return invalid_key("PKCS#8 payload");
        fields = asn1::reader(value->value);
    }

    if (format == private_key_format::rsa_pkcs1) {
        if (!version(fields, 0)) return invalid_key("PKCS#1 version");
        unsigned bits = 0;
        for (unsigned i = 0; i < 8; ++i) {
            auto n = fields.take();
            if (!n || n->tag != 2 || n->value.empty() || n->value.front() >= std::byte{0x80}) {
                return invalid_key("PKCS#1 integer");
            }
            auto value = n->value;
            if (value.front() == std::byte{}) {
                value = value.subspan(1);
                if (value.empty() || value.front() < std::byte{0x80}) return invalid_key("PKCS#1 padding");
            }
            if (i == 0) {
                bits = static_cast<unsigned>(value.size() * 8);
                if (value.front() < std::byte{0x80} || !detail::supported_rsa_bits(bits)) {
                    return std::unexpected(error{key_errc::invalid_key_size, "PKCS#1 modulus"});
                }
            }
            if (value.size() > bits / 8) return invalid_key("PKCS#1 component size");
        }
        if (!fields.empty()) return invalid_key("PKCS#1 fields");
        return detail::key_input{requested, signature_scheme::rsa_pss_sha256, bits, input};
    }

    if (format != private_key_format::ec_sec1) {
        return std::unexpected(error{ssc::errc::invalid_argument, "private key format"});
    }
    if (!version(fields, 1)) return invalid_key("SEC1 version");
    auto scalar = fields.take();
    if (!scalar || scalar->tag != 4) return invalid_key("SEC1 private key");
    auto field = fields.take();
    if (field && field->tag == 0xa0) {
        if (!equals(field->value, p256)) return std::unexpected(error{key_errc::unsupported_curve, "SEC1 curve"});
        field = fields.take();
    } else if (!wrapped) {
        return invalid_key("missing SEC1 curve");
    }
    if (scalar->value.size() != 32) return invalid_key("SEC1 scalar size");
    if (field) {
        if (field->tag != 0xa1) return invalid_key("SEC1 fields");
        asn1::reader pub(field->value);
        auto bits = pub.take();
        if (!bits || !pub.empty() || bits->tag != 3 || bits->value.size() != 66 ||
            bits->value[0] != std::byte{} || bits->value[1] != std::byte{4}) return invalid_key("SEC1 public key");
    }
    if (!fields.empty()) return invalid_key("SEC1 trailing fields");
    return detail::key_input{requested, signature_scheme::ecdsa_p256_sha256, 256, input};
}

result<private_key> private_key::import_unencrypted_der(private_key_format format, byte_view input,
    key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return import_unencrypted_der(ctx, format, input, policy); });
}

result<private_key> private_key::import_unencrypted_der(const provider_context& ctx, private_key_format format,
    byte_view input, key_export_policy policy)
{
    if (!detail::valid_policy(policy)) return std::unexpected(error{ssc::errc::invalid_argument, "key export policy"});
    if (input.size() > max_key_der) return std::unexpected(error{ssc::errc::limit_exceeded, "private key DER"});
    auto parsed = inspect_key(format, input);
    if (!parsed) return std::unexpected(parsed.error());
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::import_cng_key(ctx, *parsed, policy).transform(detail::private_key_impl::wrap);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::import_openssl_key(ctx, *parsed, policy).transform(detail::private_key_impl::wrap);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "private key import"});
    }
}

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
    if (!plain) return std::unexpected(plain.error());
    auto key = import_unencrypted_der(ctx, private_key_format::pkcs8, plain->bytes(), policy);
    if (!key && key.error().code != ssc::errc::provider_failure) return detail::decryption_failed();
    return key;
}

static result<private_key> import_key_pem(const provider_context& ctx, std::string_view pem,
    std::optional<byte_view> password, key_export_policy policy)
{
    if (pem.size() > max_key_pem) return std::unexpected(error{ssc::errc::limit_exceeded, "private key PEM"});
    struct label { std::string_view begin, end; std::optional<private_key_format> format; };
    static constexpr label labels[] = {
        {"-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", private_key_format::pkcs8},
        {"-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", private_key_format::rsa_pkcs1},
        {"-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", private_key_format::ec_sec1},
        {"-----BEGIN ENCRYPTED PRIVATE KEY-----", "-----END ENCRYPTED PRIVATE KEY-----", std::nullopt}
    };
    pem = detail::trim_pem(pem);
    if (pem.empty()) return invalid_key("empty key PEM");
    for (auto [begin, end, format] : labels) {
        if (password.has_value() == format.has_value()) continue;
        if (pem.size() < begin.size() + end.size() || !pem.starts_with(begin) || !pem.ends_with(end)) continue;
        auto body = pem.substr(begin.size(), pem.size() - begin.size() - end.size());
        if ((!body.starts_with('\n') && !body.starts_with("\r\n")) || !body.ends_with('\n')) {
            return invalid_key("private key PEM boundaries");
        }
        auto size = detail::decoded_size(body);
        if (!size || !*size) return invalid_key("private key Base64");
        if (*size > max_key_der) return std::unexpected(error{ssc::errc::limit_exceeded, "private key DER"});
        secure_buffer decoded(*size + 2);
        auto status = detail::decode_base64(ctx.selected_provider(), body, decoded.bytes(), *size);
        if (!status) return std::unexpected(status.error());
        auto der = decoded.bytes().first(*size);
        if (password) return private_key::import_encrypted_pkcs8(ctx, *password, der, policy);
        return private_key::import_unencrypted_der(ctx, *format, der, policy);
    }
    return invalid_key(password ? "expected one encrypted private key PEM" : "expected one unencrypted private key PEM");
}

result<private_key> private_key::import_from_pem(std::string_view pem, key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return import_from_pem(ctx, pem, policy); });
}

result<private_key> private_key::import_from_pem(const provider_context& ctx, std::string_view pem,
    key_export_policy policy)
{
    return import_key_pem(ctx, pem, std::nullopt, policy);
}

result<private_key> private_key::import_from_encrypted_pem(std::string_view pem, byte_view password,
    key_export_policy policy)
{
    return provider_context::create().and_then([=](auto ctx) { return import_from_encrypted_pem(ctx, pem, password, policy); });
}

result<private_key> private_key::import_from_encrypted_pem(const provider_context& ctx, std::string_view pem,
    byte_view password, key_export_policy policy)
{
    return import_key_pem(ctx, pem, password, policy);
}

}
