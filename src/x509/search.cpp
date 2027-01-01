import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.name_match;

namespace ssc::x509 {

template<class Predicate>
result<certificate_collection> certificate_collection::select(Predicate matches) const
{
    certificate_collection selected(context_);
    for (const auto& cert : entries_) {
        auto match = matches(cert);
        if (!match) return std::unexpected(match.error());
        if (*match) selected.entries_.push_back(cert);
    }
    return selected;
}

static std::size_t thumbprint_size(crypto::hash_algorithm algorithm)
{
    switch (algorithm) {
    case crypto::hash_algorithm::sha256: return 32;
    case crypto::hash_algorithm::sha384: return 48;
    case crypto::hash_algorithm::sha512: return 64;
    default: return 0;
    }
}

result<certificate_collection> certificate_collection::find_by_thumbprint(
    crypto::hash_algorithm algorithm, byte_view thumbprint) const
{
    auto size = thumbprint_size(algorithm);
    if (!size) return std::unexpected(error{errc::invalid_argument, "find_by_thumbprint"});
    if (thumbprint.size() != size) return certificate_collection(context_);
    return select([&](const certificate& cert) {
        return cert.fingerprint(algorithm).transform([&](const crypto::digest& actual) {
            return std::ranges::equal(actual.value, thumbprint);
        });
    });
}

static result<bool> decode_thumbprint(std::string_view hex, std::span<std::byte> buffer)
{
    if (hex.size() % 2) return std::unexpected(error{errc::invalid_argument, "thumbprint hex"});
    // FindByThumbprint rejects malformed hex even when the length cannot match.
    const bool exact_size = hex.size() / 2 == buffer.size();
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        auto first = hex.data() + i;
        unsigned char value;
        auto [end, status] = std::from_chars(first, first + 2, value, 16);
        if (status != std::errc{} || end != first + 2) {
            return std::unexpected(error{errc::invalid_argument, "thumbprint hex"});
        }
        if (exact_size) buffer[i / 2] = static_cast<std::byte>(value);
    }
    return exact_size;
}

result<certificate_collection> certificate_collection::find_by_thumbprint(
    crypto::hash_algorithm algorithm, std::string_view hex) const
{
    auto size = thumbprint_size(algorithm);
    if (!size) return std::unexpected(error{errc::invalid_argument, "find_by_thumbprint"});
    std::array<std::byte, 64> buffer;
    auto thumbprint = std::span(buffer).first(size);
    auto decoded = decode_thumbprint(hex, thumbprint);
    if (!decoded) return std::unexpected(decoded.error());
    if (!*decoded) return certificate_collection(context_);
    return find_by_thumbprint(algorithm, thumbprint);
}

result<certificate_collection> certificate_collection::find_by_legacy_sha1_thumbprint(byte_view thumbprint) const
{
    if (thumbprint.size() != 20) return certificate_collection(context_);
    return select([&](const certificate& cert) {
        return cert.legacy_sha1_thumbprint().transform([&](const bytes& actual) {
            return std::ranges::equal(actual, thumbprint);
        });
    });
}

result<certificate_collection> certificate_collection::find_by_legacy_sha1_thumbprint(std::string_view hex) const
{
    std::array<std::byte, 20> thumbprint;
    auto decoded = decode_thumbprint(hex, thumbprint);
    if (!decoded) return std::unexpected(decoded.error());
    if (!*decoded) return certificate_collection(context_);
    return find_by_legacy_sha1_thumbprint(thumbprint);
}

result<certificate_collection> certificate_collection::find(const by_fingerprint& filter) const
{
    return find_by_thumbprint(filter.id.algorithm, filter.id.value);
}

result<certificate_collection> certificate_collection::find_name(byte_view encoded, bool for_issuer) const
{
    if (encoded.empty()) return std::unexpected(error{errc::invalid_argument, "distinguished name"});
    return select([&](const certificate& cert) {
        return cert.impl_->encoded_name(for_issuer).transform([&](byte_view actual) {
            return std::ranges::equal(actual, encoded);
        });
    });
}

result<certificate_collection> certificate_collection::find(const by_subject& filter) const
{
    return find_name(filter.name.encoded(), false);
}

result<certificate_collection> certificate_collection::find(const by_issuer& filter) const
{
    return find_name(filter.name.encoded(), true);
}

result<certificate_collection> certificate_collection::find(const by_common_name& filter) const
{
    if (filter.name.empty() || filter.name.contains('\0')) {
        return std::unexpected(error{errc::invalid_argument, "by_common_name"});
    }
    return select([&](const certificate& cert) -> result<bool> {
        auto subject = cert.subject_name();
        if (!subject) {
            // Like .NET subject searches, an undecodable X.500 name cannot match.
            if (subject.error().code == certificate_errc::invalid_encoding) return false;
            return std::unexpected(subject.error());
        }
        for (const auto& rdn : subject->rdns()) {
            for (const auto& attr : rdn) {
                if (attr.oid == "2.5.4.3" && attr.text && detail::equal_name(*attr.text, filter.name)) return true;
            }
        }
        return false;
    });
}

result<certificate_collection> certificate_collection::find(const by_dns_san& filter) const
{
    if (filter.name.empty() || std::ranges::any_of(filter.name, [](unsigned char c) { return c <= 32 || c >= 127; })) {
        return std::unexpected(error{errc::invalid_argument, "by_dns_san"});
    }
    return select([&](const certificate& cert) -> result<bool> {
        auto san = cert.get_extension<subject_alternative_name>();
        if (!san) return std::unexpected(san.error());
        return *san && std::ranges::any_of((*san)->value.dns_names,
            [&](const auto& name) { return detail::equal_name(name, filter.name); });
    });
}

result<certificate_collection> certificate_collection::find(const by_serial_number& filter) const
{
    byte_view number = filter.number;
    if (number.empty()) return std::unexpected(error{errc::invalid_argument, "by_serial_number"});
    while (number.size() > 1 && number.front() == std::byte{}) number = number.subspan(1);
    return select([&](const certificate& cert) {
        return cert.normalized_serial_number().transform([&](const bytes& serial) {
            return std::ranges::equal(serial, number);
        });
    });
}

result<certificate_collection> certificate_collection::find(valid_at filter) const
{
    return select([&](const certificate& cert) -> result<bool> {
        auto start = cert.not_before();
        if (!start) return std::unexpected(start.error());
        auto end = cert.not_after();
        if (!end) return std::unexpected(end.error());
        return *start <= filter.time && filter.time <= *end;
    });
}

}
