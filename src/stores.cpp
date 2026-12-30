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
#include <iterator>
#endif

namespace ssc::x509 {

std::error_code make_error_code(store_errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.x509.store"; }
        std::string message(int value) const override
        {
            switch (static_cast<store_errc>(value)) {
            case store_errc::not_found: return "Certificate not found";
            case store_errc::already_exists: return "Certificate already exists";
            case store_errc::access_denied: return "Certificate store access denied";
            case store_errc::read_only: return "Certificate store is read-only";
            case store_errc::store_not_found: return "Certificate store not found";
            }
            return "Unknown SSC certificate store error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

certificate_store::certificate_store(detail::store_ptr impl) : impl_(std::move(impl)) {}
certificate_store::certificate_store(certificate_store&&) noexcept = default;
certificate_store& certificate_store::operator=(certificate_store&&) noexcept = default;
certificate_store::~certificate_store() = default;

result<certificate_store> certificate_store::open_memory()
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return open_memory(*ctx);
}

result<certificate_store> certificate_store::open_memory(const provider_context& ctx)
{
    auto store = detail::backend_for(ctx.selected_provider()).open_memory(ctx);
    if (!store) return std::unexpected(store.error());
    return certificate_store(std::move(*store));
}

result<certificate_store> certificate_store::open(store_name name, store_location location, open_mode mode)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return open(*ctx, name, location, mode);
}

result<certificate_store> certificate_store::open(const provider_context& ctx, store_name name,
    store_location location, open_mode mode)
{
    if ((name != store_name::my && name != store_name::root && name != store_name::certificate_authority) ||
        (location != store_location::current_user && location != store_location::local_machine) ||
        (mode != open_mode::read_only && mode != open_mode::read_write)) {
        return std::unexpected(error{errc::invalid_argument, "certificate_store::open"});
    }
    auto open_system = detail::backend_for(ctx.selected_provider()).open_system;
    if (!open_system) return std::unexpected(error{errc::not_supported, "certificate_store::open"});
    if (mode == open_mode::read_write && name != store_name::my) {
        return std::unexpected(error{store_errc::read_only, "certificate_store::open"});
    }
    auto store = open_system(ctx, name, location, mode);
    if (!store) return std::unexpected(store.error());
    return certificate_store(std::move(*store));
}

result<certificate_collection> certificate_store::certificates() const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::certificates"});
    certificate_collection snapshot(impl_->context);
    auto status = impl_->copy_to(snapshot.entries_);
    if (!status) return std::unexpected(status.error());
    return snapshot;
}

result<void> certificate::check_provider(provider choice) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate"});
    if (selected_provider() != choice) return std::unexpected(error{errc::provider_mismatch, "certificate"});
    return {};
}

result<void> certificate_store::add(const certificate& cert)
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::add"});
    if (auto status = cert.check_provider(impl_->context.selected_provider()); !status) return status;
    return impl_->add(cert);
}

result<void> certificate_store::remove(const certificate& cert)
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::remove"});
    if (auto status = cert.check_provider(impl_->context.selected_provider()); !status) return status;
    return impl_->remove(cert);
}

certificate_collection::certificate_collection() : certificate_collection(provider_context::create().value()) {}

result<std::size_t> certificate_collection::add(const certificate& cert)
{
    auto status = cert.check_provider(selected_provider());
    if (!status) return std::unexpected(status.error());
    entries_.push_back(cert);
    return entries_.size() - 1;
}

result<void> certificate_collection::add_range(std::span<const certificate> certs)
{
    if (certs.empty()) return {};
    for (const auto& cert : certs) {
        if (auto status = cert.check_provider(selected_provider()); !status) return status;
    }
    // The input may be a span into this collection, including the entire collection.
    std::vector<certificate> batch(certs.begin(), certs.end());
    entries_.insert(entries_.end(), std::make_move_iterator(batch.begin()), std::make_move_iterator(batch.end()));
    return {};
}

result<std::vector<certificate>::const_iterator> certificate_collection::locate(const certificate& cert) const
{
    auto status = cert.check_provider(selected_provider());
    if (!status) return std::unexpected(status.error());
    return std::ranges::find_if(entries_, [&](const certificate& entry) {
        return std::ranges::equal(entry.raw_data(), cert.raw_data());
    });
}

result<bool> certificate_collection::contains(const certificate& cert) const
{
    return locate(cert).transform([this](auto found) { return found != entries_.end(); });
}

result<void> certificate_collection::remove(const certificate& cert)
{
    auto found = locate(cert);
    if (!found) return std::unexpected(found.error());
    if (*found == entries_.end()) return std::unexpected(error{store_errc::not_found, "certificate_collection::remove"});
    entries_.erase(*found);
    return {};
}

result<void> certificate_collection::remove_range(std::span<const certificate> certs)
{
    if (certs.empty()) return {};
    auto remaining = *this;
    for (const auto& cert : certs) {
        if (auto status = remaining.remove(cert); !status) return status;
    }
    entries_.swap(remaining.entries_);
    return {};
}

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
