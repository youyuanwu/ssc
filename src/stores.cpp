#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.backend;
#else
#include <ssc/x509.hpp>
#include "x509_backend.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#endif

namespace ssc::x509 {

result<certificate_store> certificate_store::open_memory()
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return open_memory(*ctx);
}

result<certificate_store> certificate_store::open_memory(const provider_context& ctx)
{
    return certificate_store(ctx.selected_provider());
}

result<certificate_collection> certificate_store::certificates() const
{
    if (!contents_) return std::unexpected(error{errc::invalid_state, "certificate_store::certificates"});
    return *contents_;
}

result<std::vector<certificate>::iterator> certificate_store::locate(const certificate& cert)
{
    if (!contents_ || !cert.impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::locate"});
    if (cert.selected_provider() != contents_->selected_provider()) {
        return std::unexpected(error{errc::provider_mismatch, "certificate_store::locate"});
    }
    return std::ranges::find_if(contents_->entries_, [&](const certificate& entry) {
        return std::ranges::equal(entry.raw_data(), cert.raw_data());
    });
}

result<void> certificate_store::add(const certificate& cert)
{
    auto found = locate(cert);
    if (!found) return std::unexpected(found.error());
    if (*found != contents_->entries_.end()) {
        return std::unexpected(error{errc::already_exists, "certificate_store::add"});
    }
    contents_->entries_.push_back(cert);
    return {};
}

result<void> certificate_store::remove(const certificate& cert)
{
    auto found = locate(cert);
    if (!found) return std::unexpected(found.error());
    if (*found == contents_->entries_.end()) {
        return std::unexpected(error{errc::not_found, "certificate_store::remove"});
    }
    contents_->entries_.erase(*found);
    return {};
}

template<class Predicate>
result<certificate_collection> certificate_collection::select(Predicate matches) const
{
    certificate_collection selected(provider_);
    for (const auto& cert : entries_) {
        auto match = matches(cert);
        if (!match) return std::unexpected(match.error());
        if (*match) selected.entries_.push_back(cert);
    }
    return selected;
}

static bool valid_size(crypto::hash_algorithm algorithm, std::size_t size)
{
    switch (algorithm) {
    case crypto::hash_algorithm::sha256: return size == 32;
    case crypto::hash_algorithm::sha384: return size == 48;
    case crypto::hash_algorithm::sha512: return size == 64;
    default: return false;
    }
}

result<certificate_collection> certificate_collection::find_by_thumbprint(
    crypto::hash_algorithm algorithm, byte_view thumbprint) const
{
    if (!valid_size(algorithm, thumbprint.size())) {
        return std::unexpected(error{errc::invalid_argument, "find_by_thumbprint"});
    }
    return select([&](const certificate& cert) {
        return cert.fingerprint(algorithm).transform([&](const crypto::digest& actual) {
            return std::ranges::equal(actual.value, thumbprint);
        });
    });
}

result<certificate_collection> certificate_collection::find_by_thumbprint(
    crypto::hash_algorithm algorithm, std::string_view hex) const
{
    if (hex.size() % 2 || !valid_size(algorithm, hex.size() / 2)) {
        return std::unexpected(error{errc::invalid_argument, "find_by_thumbprint"});
    }
    std::array<std::byte, 64> buffer;
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        auto first = hex.data() + i;
        unsigned char value;
        auto [end, status] = std::from_chars(first, first + 2, value, 16);
        if (status != std::errc{} || end != first + 2) {
            return std::unexpected(error{errc::invalid_argument, "thumbprint hex"});
        }
        buffer[i / 2] = static_cast<std::byte>(value);
    }
    return find_by_thumbprint(algorithm, byte_view(buffer).first(hex.size() / 2));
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

static bool equal_name(std::string_view left, std::string_view right)
{
    auto fold = [](char c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    return std::ranges::equal(left, right, std::ranges::equal_to{}, fold, fold);
}

result<certificate_collection> certificate_collection::find(const by_common_name& filter) const
{
    if (filter.name.empty() || filter.name.contains('\0')) {
        return std::unexpected(error{errc::invalid_argument, "by_common_name"});
    }
    return select([&](const certificate& cert) -> result<bool> {
        auto subject = cert.subject_name();
        if (!subject) return std::unexpected(subject.error());
        for (const auto& rdn : subject->rdns()) {
            for (const auto& attr : rdn) {
                if (attr.oid == "2.5.4.3" && attr.text && equal_name(*attr.text, filter.name)) return true;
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
            [&](const auto& name) { return equal_name(name, filter.name); });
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
