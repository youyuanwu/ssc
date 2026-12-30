import std;
import ssc.x509;

namespace ssc::x509 {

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

}
