import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.der;
import ssc.crypto.keys;

namespace ssc::x509 {

using der::invalid;

static result<byte_view> subject_public_key_info(byte_view der_bytes)
{
    // Preserve the exact AlgorithmIdentifier (including absent vs NULL parameters)
    // instead of re-encoding it from a provider's decoded key.
    auto outer = der::reader(der_bytes).take();
    if (!outer || outer->tag != 0x30) return invalid("certificate");
    auto tbs = der::reader(outer->value).take();
    if (!tbs || tbs->tag != 0x30) return invalid("TBSCertificate");
    der::reader fields(tbs->value);
    auto serial = fields.take();
    if (serial && serial->tag == 0xa0) serial = fields.take();
    if (!serial || serial->tag != 0x02) return invalid("serial number");
    // Signature, issuer, validity, subject, then SubjectPublicKeyInfo.
    for (int i = 0; i < 4; ++i) {
        auto field = fields.take();
        if (!field || field->tag != 0x30) return invalid("TBSCertificate");
    }
    auto spki = fields.take();
    if (!spki || spki->tag != 0x30) return invalid("SubjectPublicKeyInfo");
    return spki->encoded;
}

result<crypto::public_key> certificate::public_key() const
{
    struct certificate_key final : crypto::detail::public_key_impl {
        certificate_key(detail::certificate_ptr cert, std::string oid, byte_view spki)
            : public_key_impl(cert->context, std::move(oid), spki), cert(std::move(cert)) {}

        result<unsigned> key_size() const override { return cert->key_size(); }
        detail::certificate_ptr cert;
    };

    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    auto algorithm = impl_->key_algorithm();
    if (!algorithm) return std::unexpected(algorithm.error());
    return certificate_key::wrap(std::make_shared<certificate_key>(impl_, std::move(*algorithm), *spki));
}

bool certificate::has_private_key() const noexcept
{
    return key_ || (impl_ && impl_->has_native_key());
}

static result<void> check_ec_signing_usage(const certificate& cert)
{
    auto usage = cert.get_extension<key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage) return detail::check_ec_signing_usage((*usage)->value);
    return {};
}

result<crypto::private_key> certificate::get_private_key() const
{
    constexpr auto operation = "certificate::get_private_key";
    if (!impl_) return std::unexpected(error{errc::invalid_state, operation});
    if (key_) return crypto::detail::private_key_impl::wrap(key_);
    if (!impl_->has_native_key()) return std::unexpected(error{crypto::key_errc::key_not_found, operation});
    auto oid = impl_->key_algorithm();
    if (!oid) return std::unexpected(oid.error());
    crypto::signature_scheme scheme;
    if (*oid == crypto::detail::rsa_oid) {
        scheme = crypto::signature_scheme::rsa_pss_sha256;
    } else if (*oid == crypto::detail::ec_oid) {
        if (auto usage = check_ec_signing_usage(*this); !usage) return std::unexpected(usage.error());
        scheme = crypto::signature_scheme::ecdsa_p256_sha256;
    } else {
        return std::unexpected(error{crypto::key_errc::incompatible_key, operation});
    }
    auto bits = impl_->key_size();
    if (!bits) return std::unexpected(bits.error());
    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    return impl_->acquire_native_key(scheme, *bits, *spki);
}

result<certificate> certificate::copy_with_private_key(const crypto::private_key& key) const
{
    constexpr auto operation = "certificate::copy_with_private_key";
    if (!impl_) return std::unexpected(error{errc::invalid_state, operation});
    if (has_private_key()) return std::unexpected(error{crypto::key_errc::key_already_present, operation});
    auto retained = crypto::detail::private_key_impl::retain(key);
    if (!retained) return std::unexpected(error{errc::invalid_state, operation});
    if (auto status = check_provider(retained->context.selected_provider()); !status) {
        return std::unexpected(status.error());
    }
    auto oid = impl_->key_algorithm();
    if (!oid) return std::unexpected(oid.error());
    const bool ec = retained->scheme == crypto::signature_scheme::ecdsa_p256_sha256;
    if (*oid != (ec ? crypto::detail::ec_oid : crypto::detail::rsa_oid)) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, operation});
    }
    if (ec) {
        if (auto usage = check_ec_signing_usage(*this); !usage) return std::unexpected(usage.error());
    }
    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    auto match = retained->matches(*spki);
    if (!match) return std::unexpected(match.error());
    if (!*match) return std::unexpected(error{crypto::key_errc::key_mismatch, operation});
    certificate copy(*this);
    copy.key_ = std::move(retained);
    return copy;
}

}
