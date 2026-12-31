import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.file;
import ssc.x509.name_match;

namespace ssc::x509 {

namespace fs = std::filesystem;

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
    return detail::equal_name(ext.native(), ".pem") || detail::equal_name(ext.native(), ".crt") ||
        detail::equal_name(ext.native(), ".cer") || detail::equal_name(ext.native(), ".der");
}

namespace detail {

struct directory_store final : store_impl {
    directory_store(provider_context ctx, fs::path path, directory_store_limits limits)
        : store_impl(ctx), path_(std::move(path)), limits_(limits) {}

    result<void> add(const certificate&) override
    {
        return std::unexpected(error{store_errc::read_only, "certificate_store::add"});
    }

    result<void> import_identity(const certificate&, std::optional<std::string_view>) override
    {
        return std::unexpected(error{store_errc::read_only, "certificate_store::import_identity"});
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

}
