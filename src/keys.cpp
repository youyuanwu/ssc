#ifdef SSC_BUILD_MODULES
import std;
import ssc.crypto;
import ssc.crypto.backend;
#else
#include "backend.hpp"
#include <algorithm>
#include <array>
#include <type_traits>
#include <utility>
#endif

#include "public_key.hpp"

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
            case key_errc::key_not_found: return "Certificate has no private key";
            case key_errc::key_already_present: return "Certificate already has a private key";
            case key_errc::key_mismatch: return "Private key does not match the certificate";
            case key_errc::invalid_key_encoding: return "Invalid private key encoding";
            case key_errc::key_not_exportable: return "Private key export is not permitted";
            case key_errc::key_decryption_failed: return "Incorrect password or invalid encrypted private key";
            }
            return "Unknown SSC key error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

static result<void> encode_lines(provider choice, byte_view der, std::span<char> output)
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::cng_encode_base64_lines(der, output);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_encode_base64_lines(der, output);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "encode_pem"});
    }
}

template<class Buffer>
static result<Buffer> pem_buffer(provider choice, byte_view der, std::string_view label)
{
    const auto header = std::string("-----BEGIN ") + std::string(label) + "-----\n";
    const auto footer = std::string("-----END ") + std::string(label) + "-----";
    const auto encoded = (der.size() + 2) / 3 * 4;
    const auto body = encoded + (encoded + 63) / 64;
    Buffer result;
    result.resize(header.size() + body + footer.size());
    std::span<char> output;
    if constexpr (std::is_same_v<Buffer, secure_buffer>) {
        output = {reinterpret_cast<char*>(result.bytes().data()), result.bytes().size()};
    } else {
        output = result;
    }
    std::ranges::copy(header, output.begin());
    // Both encoders can write a NUL terminator where the footer will start.
    auto status = encode_lines(choice, der, output.subspan(header.size(), body + 1));
    if (!status) return std::unexpected(status.error());
    std::ranges::copy(footer, output.last(footer.size()).begin());
    return result;
}

result<std::string> detail::encode_pem(provider choice, byte_view der, const char* label)
{
    return pem_buffer<std::string>(choice, der, label);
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
    return pem_buffer<secure_buffer>(impl_->context.selected_provider(), der->bytes(), "PRIVATE KEY");
}

result<secure_buffer> private_key::export_encrypted_pkcs8_pem(byte_view password, int iterations) const
{
    auto der = export_encrypted_pkcs8(password, iterations);
    if (!der) return std::unexpected(der.error());
    return pem_buffer<secure_buffer>(impl_->context.selected_provider(), der->bytes(), "ENCRYPTED PRIVATE KEY");
}

result<crypto::public_key> private_key::public_key() const
{
    struct generated_public_key final : detail::public_key_impl {
        generated_public_key(const detail::private_key_impl& key, bytes encoded)
            : public_key_impl(key.context, key.scheme == signature_scheme::rsa_pss_sha256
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

static bool valid_scheme(signature_scheme scheme)
{
    return scheme == signature_scheme::rsa_pss_sha256 || scheme == signature_scheme::ecdsa_p256_sha256;
}

result<bytes> private_key::sign(signature_scheme scheme, byte_view data) const
{
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "private_key::sign"});
    if (!valid_scheme(scheme)) return std::unexpected(error{key_errc::invalid_signature_scheme, "private_key::sign"});
    if (impl_->scheme != scheme) return std::unexpected(error{key_errc::incompatible_key, "private_key::sign"});
    auto digest = hash(impl_->context, hash_algorithm::sha256, data);
    if (!digest) return std::unexpected(digest.error());
    return impl_->sign_hash(digest->value);
}

// P-256 signatures have two positive DER INTEGERs with short-form lengths.
// Enforce the same framing before EVP verification and CNG's fixed-width conversion.
static bool decode_p256(byte_view der, std::span<std::byte, 64> raw)
{
    if (der.size() < 8 || der.size() > 72 || der[0] != std::byte{0x30} ||
        std::to_integer<unsigned>(der[1]) != der.size() - 2) return false;
    der = der.subspan(2);
    for (auto dest : {raw.first<32>(), raw.last<32>()}) {
        if (der.size() < 3 || der[0] != std::byte{2}) return false;
        auto length = std::to_integer<unsigned>(der[1]);
        if (!length || length > der.size() - 2) return false;
        auto value = der.subspan(2, length);
        der = der.subspan(2 + length);
        if (value.front() >= std::byte{0x80}) return false;
        if (value.front() == std::byte{}) {
            if (length == 1 || value[1] < std::byte{0x80}) return false;
            value = value.subspan(1);
        }
        if (value.size() > dest.size()) return false;
        std::ranges::copy(value, dest.last(value.size()).begin());
    }
    return der.empty();
}

result<bool> public_key::verify(signature_scheme scheme, byte_view data, byte_view signature) const
{
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "public_key::verify"});
    if (!valid_scheme(scheme)) return std::unexpected(error{key_errc::invalid_signature_scheme, "public_key::verify"});
    const bool rsa = scheme == signature_scheme::rsa_pss_sha256;
    if (impl_->algorithm != (rsa ? detail::rsa_oid : detail::ec_oid)) {
        return std::unexpected(error{key_errc::incompatible_key, "public_key::verify"});
    }
    auto bits = key_size();
    if (!bits) return std::unexpected(bits.error());
    if (rsa ? *bits < 2048 : *bits != 256) {
        return std::unexpected(error{key_errc::incompatible_key, "public_key::verify"});
    }
    std::array<std::byte, 64> raw{};
    if (rsa ? signature.size() != (*bits + 7) / 8 : !decode_p256(signature, raw)) return false;
    auto digest = hash(impl_->context, hash_algorithm::sha256, data);
    if (!digest) return std::unexpected(digest.error());
    switch (selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng:
        return detail::cng_verify(scheme, impl_->spki, digest->value, rsa ? signature : byte_view(raw));
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl:
        return detail::openssl_verify(scheme, impl_->spki, digest->value, signature);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "public_key::verify"});
    }
}

}
