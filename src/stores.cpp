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
#include <set>
#endif

#include "certificate_file.hpp"

namespace ssc::x509 {

namespace fs = std::filesystem;

template<class Text>
static bool equal_name(const Text& left, std::string_view right)
{
    auto fold = [](auto c) { return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; };
    return std::ranges::equal(left, right, std::ranges::equal_to{}, fold, fold);
}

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

static std::unexpected<error> directory_error(std::string_view operation, std::error_code ec)
{
    std::error_code code = errc::io_error;
    if (ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted) {
        code = store_errc::access_denied;
    } else if (ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory) {
        code = store_errc::store_not_found;
    }
#ifdef _WIN32
    constexpr auto source = error_source::win32;
#else
    constexpr auto source = error_source::posix;
#endif
    return std::unexpected(error{code, operation, source, static_cast<std::uint64_t>(ec.value())});
}

static bool certificate_file(const fs::path& path)
{
    auto ext = path.extension();
    return equal_name(ext.native(), ".pem") || equal_name(ext.native(), ".crt") ||
        equal_name(ext.native(), ".cer") || equal_name(ext.native(), ".der");
}

namespace detail {

struct directory_store final : store_impl {
    directory_store(provider_context ctx, fs::path path, directory_store_limits limits)
        : store_impl(ctx), path_(std::move(path)), limits_(limits) {}

    result<void> add(const certificate&) override
    {
        return std::unexpected(error{store_errc::read_only, "certificate_store::add"});
    }

    result<void> remove(const certificate&) override
    {
        return std::unexpected(error{store_errc::read_only, "certificate_store::remove"});
    }

    result<void> copy_to(std::vector<certificate>& entries) const override
    {
        std::error_code ec;
        fs::directory_iterator it(path_, ec);
        if (ec) return directory_error("open certificate directory", ec);
        std::vector<fs::path> paths;
        for (; it != fs::directory_iterator{}; it.increment(ec)) {
            const auto& path = it->path();
            if (!certificate_file(path)) continue;
            auto status = it->symlink_status(ec);
            if (ec) return directory_error("inspect certificate entry", ec);
            if (fs::is_symlink(status)) {
                status = it->status(ec);
                if (status.type() == fs::file_type::not_found) continue;
                if (ec) return directory_error("resolve certificate link", ec);
            }
            if (!fs::is_regular_file(status)) continue;
            if (paths.size() == limits_.max_files) {
                return std::unexpected(error{errc::limit_exceeded, "certificate directory file count"});
            }
            paths.push_back(path);
        }
        if (ec) return directory_error("enumerate certificate directory", ec);
        std::ranges::sort(paths);

        std::set<fs::path> files;
        std::vector<fs::path> hard_links;
        // Views point into immutable certificate handles retained by the snapshot.
        auto less = [](byte_view a, byte_view b) { return std::ranges::lexicographical_compare(a, b); };
        std::set<byte_view, decltype(less)> seen;
        auto remaining = limits_;
        std::shared_ptr<const fs::path> source;
        auto append = [&](const certificate& cert) {
            auto der = cert.raw_data();
            remaining.max_der_bytes -= der.size();
            --remaining.max_certificates;
            if (seen.insert(der).second) {
                entries.push_back(cert);
                entries.back().source_path_ = source;
            }
        };
        for (const auto& path : paths) {
            auto resolved = fs::canonical(path, ec);
            if (ec) return directory_error("resolve certificate path", ec);
            if (!files.insert(resolved).second) continue;
            // Only multiply linked files need pairwise filesystem comparisons.
            auto links = fs::hard_link_count(resolved, ec);
            if (ec) return directory_error("inspect certificate links", ec);
            if (links > 1) {
                auto duplicate = std::ranges::any_of(hard_links, [&](const fs::path& other) {
                    return fs::equivalent(resolved, other, ec) || ec;
                });
                if (ec) return directory_error("compare certificate files", ec);
                if (duplicate) continue;
                hard_links.push_back(resolved);
            }
            certificate_collection_limits limits;
            limits.max_input_bytes = std::min(limits.max_input_bytes, remaining.max_input_bytes);
            limits.max_certificates = remaining.max_certificates;
            auto file = read_certificate_file<secure_buffer>(resolved, limits.max_input_bytes, store_errc::access_denied);
            if (!file) return std::unexpected(file.error());
            byte_view input = file->bytes();
            remaining.max_input_bytes -= input.size();
            if (input.empty()) return std::unexpected(error{certificate_errc::invalid_encoding, "empty certificate file"});
            source = std::make_shared<const fs::path>(path);
            if (input.front() == std::byte{0x30}) {
                if (!remaining.max_certificates || input.size() > remaining.max_der_bytes) {
                    return std::unexpected(error{errc::limit_exceeded, "certificate directory"});
                }
                auto cert = certificate_loader::load(context, input);
                if (!cert) return std::unexpected(cert.error());
                append(*cert);
            } else {
                auto bundle = certificate_loader::load_pem_bundle(context, pem_file_content(input), limits,
                    remaining.max_der_bytes);
                if (!bundle) return std::unexpected(bundle.error());
                if (bundle->empty()) return std::unexpected(error{certificate_errc::invalid_encoding, "no PEM certificates"});
                for (const auto& cert : *bundle) append(cert);
            }
        }
        return {};
    }

private:
    fs::path path_;
    directory_store_limits limits_;
};

}

result<certificate_store> certificate_store::open_directory(const fs::path& path,
    open_mode mode, directory_store_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return open_directory(*ctx, path, mode, limits);
}

result<certificate_store> certificate_store::open_directory(const provider_context& ctx,
    const fs::path& path, open_mode mode, directory_store_limits limits)
{
    constexpr directory_store_limits defaults;
    if (path.empty() || path.native().contains(fs::path::value_type{}) ||
        (mode != open_mode::read_only && mode != open_mode::read_write) ||
        limits.max_files > defaults.max_files || limits.max_der_bytes > defaults.max_der_bytes ||
        limits.max_certificates > defaults.max_certificates || limits.max_input_bytes > defaults.max_input_bytes) {
        return std::unexpected(error{errc::invalid_argument, "certificate_store::open_directory"});
    }
    if (mode == open_mode::read_write) {
        return std::unexpected(error{store_errc::read_only, "certificate_store::open_directory"});
    }
    std::error_code ec;
    auto absolute = fs::absolute(path, ec);
    if (ec) return directory_error("resolve certificate directory", ec);
    fs::directory_iterator probe(absolute, ec);
    if (ec) return directory_error("open certificate directory", ec);
    return certificate_store(std::make_unique<detail::directory_store>(ctx, std::move(absolute), limits));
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

static result<void> decode_thumbprint(std::string_view hex, std::span<std::byte> buffer)
{
    if (hex.size() != buffer.size() * 2) {
        return std::unexpected(error{errc::invalid_argument, "thumbprint hex"});
    }
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        auto first = hex.data() + i;
        unsigned char value;
        auto [end, status] = std::from_chars(first, first + 2, value, 16);
        if (status != std::errc{} || end != first + 2) {
            return std::unexpected(error{errc::invalid_argument, "thumbprint hex"});
        }
        buffer[i / 2] = static_cast<std::byte>(value);
    }
    return {};
}

result<certificate_collection> certificate_collection::find_by_thumbprint(
    crypto::hash_algorithm algorithm, std::string_view hex) const
{
    if (!valid_size(algorithm, hex.size() / 2)) {
        return std::unexpected(error{errc::invalid_argument, "find_by_thumbprint"});
    }
    std::array<std::byte, 64> buffer;
    auto thumbprint = std::span(buffer).first(hex.size() / 2);
    auto decoded = decode_thumbprint(hex, thumbprint);
    if (!decoded) return std::unexpected(decoded.error());
    return find_by_thumbprint(algorithm, thumbprint);
}

result<certificate_collection> certificate_collection::find_by_legacy_sha1_thumbprint(byte_view thumbprint) const
{
    if (thumbprint.size() != 20) {
        return std::unexpected(error{errc::invalid_argument, "find_by_legacy_sha1_thumbprint"});
    }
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
