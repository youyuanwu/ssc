module ssc.x509.backend;
import std;

namespace ssc::x509::detail {

// X509_STORE is for trusted certificates, not arbitrary search candidates.
struct openssl_memory_store final : store_impl {
    explicit openssl_memory_store(provider_context ctx) : store_impl(ctx), entries_(ctx) {}

    result<void> add(const certificate& cert) override
    {
        auto present = entries_.contains(cert);
        if (!present) return std::unexpected(present.error());
        if (*present) return std::unexpected(error{store_errc::already_exists, "certificate_store::add"});
        return entries_.add(cert).transform([](std::size_t) {});
    }

    result<void> remove(const certificate& cert) override
    {
        return entries_.remove(cert);
    }

    result<void> copy_to(std::vector<certificate>& entries) const override
    {
        entries.assign(entries_.begin(), entries_.end());
        return {};
    }

private:
    certificate_collection entries_;
};

result<store_ptr> openssl_memory(provider_context ctx)
{
    return std::make_unique<openssl_memory_store>(ctx);
}

}
