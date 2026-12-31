import std;
import ssc.x509;
import ssc.x509.backend;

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
            case store_errc::key_rollback_failed: return "Identity installation failed and key rollback failed";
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

result<void> certificate_store::add(const certificate& cert)
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::add"});
    if (auto status = cert.check_provider(impl_->context.selected_provider()); !status) return status;
    return impl_->add(cert);
}

result<void> certificate_store::import_identity(const certificate& identity)
{
    return install(identity, std::nullopt);
}

result<void> certificate_store::import_identity(const certificate& identity, std::string_view key_name)
{
    return install(identity, key_name);
}

result<void> certificate_store::install(const certificate& identity, std::optional<std::string_view> key_name)
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::import_identity"});
    if (auto status = identity.check_provider(impl_->context.selected_provider()); !status) return status;
    return impl_->import_identity(identity, key_name);
}

result<void> certificate_store::remove(const certificate& cert)
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "certificate_store::remove"});
    if (auto status = cert.check_provider(impl_->context.selected_provider()); !status) return status;
    return impl_->remove(cert);
}

}
