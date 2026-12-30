import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.der;
import ssc.encoding.pem;

namespace ssc::x509 {

std::error_code make_error_code(certificate_errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.x509.certificate"; }
        std::string message(int value) const override
        {
            switch (static_cast<certificate_errc>(value)) {
            case certificate_errc::invalid_encoding: return "Invalid certificate encoding";
            case certificate_errc::invalid_extension: return "Invalid certificate extension";
            case certificate_errc::duplicate_extension: return "Duplicate certificate extension";
            case certificate_errc::pkcs12_integrity_failed: return "Incorrect password or invalid PKCS#12 integrity";
            case certificate_errc::ambiguous_identity: return "Ambiguous certificate identity";
            }
            return "Unknown SSC certificate error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

result<void> certificate::check_provider(provider choice) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate"});
    if (selected_provider() != choice) return std::unexpected(error{errc::provider_mismatch, "certificate"});
    return {};
}

provider certificate::selected_provider() const noexcept { return impl_->context.selected_provider(); }
unsigned certificate::version() const noexcept { return impl_->version(); }
result<std::string> certificate::signature_algorithm() const { return impl_->signature_algorithm(); }

result<distinguished_name> certificate::subject_name() const { return impl_->subject(); }
result<distinguished_name> certificate::issuer_name() const { return impl_->issuer(); }
result<std::string> certificate::subject() const { return subject_name().transform(&distinguished_name::format); }
result<std::string> certificate::issuer() const { return issuer_name().transform(&distinguished_name::format); }
result<bytes> certificate::normalized_serial_number() const { return impl_->serial_number(); }

result<bytes> certificate::serial_number_bytes() const
{
    auto serial = normalized_serial_number();
    if (!serial) return std::unexpected(serial.error());
    if (!serial->empty() && (der::octet(serial->front()) & 0x80)) serial->insert(serial->begin(), std::byte{});
    return serial;
}

result<std::string> certificate::serial_number() const
{
    return serial_number_bytes().transform(crypto::to_hex);
}

result<std::string> certificate::get_name_info(name_type type, bool for_issuer) const
{
    if (type != name_type::simple_name && type != name_type::dns_name &&
        type != name_type::email_name && type != name_type::url_name) {
        return std::unexpected(error{errc::invalid_argument, "get_name_info"});
    }
    if (type == name_type::simple_name) {
        for (auto oid : {"2.5.4.3", "2.5.4.11", "2.5.4.10", "1.2.840.113549.1.9.1"}) {
            auto value = impl_->attribute(oid, for_issuer);
            if (!value || !value->empty()) return value;
        }
        auto name = for_issuer ? issuer_name() : subject_name();
        if (!name) return std::unexpected(name.error());
        // RDNs are stored in DER order, the reverse of display order.
        if (!name->rdns().empty()) {
            const auto& first = name->rdns().back().front();
            if (first.text) return *first.text;
        }
    }
    auto alt = decoder().get<subject_alternative_name>(
        find_extension(for_issuer ? "2.5.29.18" : subject_alternative_name::oid));
    if (!alt) return std::unexpected(alt.error());
    if (*alt) {
        auto& names = (**alt).value;
        auto& values = type == name_type::dns_name ? names.dns_names :
            type == name_type::url_name ? names.uris : names.emails;
        if (!values.empty()) return std::move(values.front());
    }
    if (type == name_type::email_name) return impl_->attribute("1.2.840.113549.1.9.1", for_issuer);
    if (type == name_type::dns_name) return impl_->attribute("2.5.4.3", for_issuer);
    return std::string{};
}

result<std::chrono::sys_seconds> certificate::not_before() const { return impl_->not_before(); }
result<std::chrono::sys_seconds> certificate::not_after() const { return impl_->not_after(); }

extension_collection::decoder certificate::decoder() const noexcept
{
    return {impl_->limits, &impl_->api};
}

result<std::optional<extension>> certificate::find_extension(std::string_view oid) const
{
    if (!extension_collection::valid_oid(oid)) return std::unexpected(error{errc::invalid_argument, "extension OID"});
    return impl_->find_extension(std::string(oid));
}

result<extension_collection> certificate::extensions() const
{
    auto entries = impl_->extensions();
    if (!entries) return std::unexpected(entries.error());
    extension_collection collection;
    collection.entries_ = std::move(*entries);
    collection.decoder_ = decoder();
    return collection;
}

result<crypto::digest> certificate::fingerprint(crypto::hash_algorithm algorithm) const
{
    return crypto::hash(impl_->context, algorithm, impl_->encoded());
}

result<bytes> certificate::legacy_sha1_thumbprint() const
{
    return impl_->legacy_sha1_thumbprint();
}

bytes certificate::export_der() const
{
    auto data = impl_->encoded();
    return bytes(data.begin(), data.end());
}

result<std::string> certificate::fingerprint_hex(crypto::hash_algorithm algorithm) const
{
    return fingerprint(algorithm).transform([](const crypto::digest& digest) { return crypto::to_hex(digest.value); });
}

std::optional<std::filesystem::path> certificate::source_path() const
{
    if (!source_path_) return std::nullopt;
    return *source_path_;
}

byte_view certificate::raw_data() const & noexcept { return impl_->encoded(); }

result<std::string> certificate::export_pem() const
{
    return encoding::encode_pem(selected_provider(), impl_->encoded(), "CERTIFICATE");
}

}
