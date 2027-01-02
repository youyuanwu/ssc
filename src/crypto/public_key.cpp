import std;
import ssc.crypto;
import ssc.crypto.keys;
import ssc.crypto.key_formats;
import ssc.encoding.der;
#ifdef SSC_ENABLE_CNG
import ssc.crypto.windows;
#endif
#ifdef SSC_ENABLE_OPENSSL
import ssc.crypto.openssl;
#endif
import ssc.encoding.pem;

namespace ssc::crypto {

public_key::public_key(std::shared_ptr<const detail::public_key_impl> impl) : impl_(std::move(impl)) {}

provider public_key::selected_provider() const noexcept { return impl_->context.selected_provider(); }
std::string public_key::algorithm() const { return impl_->algorithm; }

result<unsigned> public_key::key_size() const
{
    if (impl_->algorithm != detail::rsa_oid && impl_->algorithm != detail::ec_oid) {
        return std::unexpected(error{ssc::errc::not_supported, "public_key::key_size"});
    }
    return impl_->key_size();
}

struct spki_fields {
    byte_view key_value;
    std::optional<byte_view> parameters;
};

static result<spki_fields> read_spki(byte_view encoded)
{
    asn1::reader outer(encoded);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return detail::invalid_key("SubjectPublicKeyInfo");
    asn1::reader fields(sequence->value);
    auto algorithm = fields.take();
    auto bits = fields.take();
    if (!algorithm || algorithm->tag != 0x30 || !bits || bits->tag != 3 || bits->value.empty() || !fields.empty()) {
        return detail::invalid_key("SubjectPublicKeyInfo fields");
    }
    asn1::reader id(algorithm->value);
    auto oid = id.take();
    if (!oid || oid->tag != 6 || oid->value.empty()) return detail::invalid_key("public key algorithm");
    std::optional<byte_view> parameters;
    if (!id.empty()) {
        auto value = id.take();
        if (!value || !id.empty()) return detail::invalid_key("public key parameters");
        parameters = value->encoded;
    }
    const auto unused = asn1::octet(bits->value.front());
    const auto key = bits->value.subspan(1);
    if (unused > 7 || (unused && (key.empty() || (asn1::octet(key.back()) & ((1u << unused) - 1))))) {
        return detail::invalid_key("subjectPublicKey padding");
    }
    return spki_fields{key, parameters};
}

result<bytes> public_key::encoded_key_value() const
{
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "public_key::encoded_key_value"});
    auto fields = read_spki(impl_->spki);
    if (!fields) return std::unexpected(fields.error());
    return bytes(fields->key_value.begin(), fields->key_value.end());
}

result<std::optional<bytes>> public_key::encoded_parameters() const
{
    if (!impl_) return std::unexpected(error{ssc::errc::invalid_state, "public_key::encoded_parameters"});
    auto fields = read_spki(impl_->spki);
    if (!fields) return std::unexpected(fields.error());
    if (!fields->parameters) return std::optional<bytes>{};
    return std::optional<bytes>(std::in_place, fields->parameters->begin(), fields->parameters->end());
}

bytes public_key::export_subject_public_key_info() const
{
    return bytes(impl_->spki.begin(), impl_->spki.end());
}

result<std::string> public_key::export_subject_public_key_info_pem() const
{
    return encoding::encode_pem(selected_provider(), impl_->spki, "PUBLIC KEY");
}

result<digest> public_key::spki_fingerprint(hash_algorithm algorithm) const
{
    return hash(impl_->context, algorithm, impl_->spki);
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
    if (!detail::valid_scheme(scheme)) return std::unexpected(error{key_errc::invalid_signature_scheme, "public_key::verify"});
    const bool rsa = detail::rsa_scheme(scheme);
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
