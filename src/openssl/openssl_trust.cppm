module ssc.x509.backend:openssl_trust;
import std;
import ssc.native.openssl;
import ssc.x509.file;
import :types;
import :openssl_names;

using namespace ssc::native::openssl;

namespace ssc::x509::detail::openssl {

namespace fs = std::filesystem;
using trust_certificate = std::unique_ptr<X509, decltype(&X509_free)>;

static bool unavailable(std::error_code ec)
{
    return ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory ||
        ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted ||
        ec == std::errc::too_many_symbolic_link_levels;
}

static std::unexpected<error> trust_error(std::error_code ec)
{
    return std::unexpected(error{errc::io_error, "enumerate system trust", file_error_source,
        static_cast<std::uint64_t>(ec.value())});
}

// Read certificates one at a time: a malformed suffix must not discard a
// valid prefix. Native hash-directory lookups also clear unrelated ERR entries.
struct trust_files {
    directory_store_limits remaining;
    std::set<fs::path> files;
    std::vector<trust_certificate> certificates;
    std::set<X509*, decltype([](X509* a, X509* b) { return X509_cmp(a, b) < 0; })> seen;

    result<void> read(const fs::path& path)
    {
        std::error_code ec;
        if (!fs::is_regular_file(path, ec)) {
            if (ec && !unavailable(ec)) return trust_error(ec);
            return {};
        }
        auto resolved = fs::canonical(path, ec);
        if (ec && !unavailable(ec)) return trust_error(ec);
        if (ec || !files.insert(resolved).second) return {};
        if (files.size() > remaining.max_files) {
            return std::unexpected(error{errc::limit_exceeded, "system trust files"});
        }
        auto file = read_certificate_file<secure_buffer>(resolved, remaining.max_input_bytes, store_errc::access_denied);
        if (!file) {
            if (file.error().code == store_errc::access_denied) return {};
            return std::unexpected(file.error());
        }
        auto input = file->bytes();
        if (input.empty()) return {};
        remaining.max_input_bytes -= input.size();
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(
            BIO_new_mem_buf(input.data(), static_cast<int>(input.size())), BIO_free);
        if (!bio) return failure("BIO_new_mem_buf", errc::provider_failure);
        auto no_password = [](char*, int, int, void*) { return -1; };
        for (;;) {
            const bool marked = ERR_set_mark() == 1;
            trust_certificate cert(PEM_read_bio_X509(bio.get(), nullptr, no_password, nullptr), X509_free);
            auto code = ERR_peek_last_error();
            if (marked) ERR_pop_to_mark();
            else ERR_clear_error();
            if (!cert) {
                if (ERR_GET_REASON(code) == ERR_R_MALLOC_FAILURE) {
                    return std::unexpected(error{errc::provider_failure, "PEM_read_bio_X509", error_source::openssl, code});
                }
                return {};
            }
            auto length = i2d_X509(cert.get(), nullptr);
            if (length <= 0) return failure("i2d_X509", errc::provider_failure);
            auto size = static_cast<std::size_t>(length);
            if (!remaining.max_certificates || size > certificate_limits{}.max_der_bytes || size > remaining.max_der_bytes) {
                return std::unexpected(error{errc::limit_exceeded, "system trust certificates"});
            }
            --remaining.max_certificates;
            remaining.max_der_bytes -= size;
            if (seen.insert(cert.get()).second) certificates.push_back(std::move(cert));
        }
    }
};

result<std::vector<trust_certificate>> system_certificates()
{
    auto bundle = path_setting(X509_get_default_cert_file_env(), X509_get_default_cert_file());
    if (!bundle) return std::unexpected(bundle.error());
    auto directories = path_setting(X509_get_default_cert_dir_env(), X509_get_default_cert_dir());
    if (!directories) return std::unexpected(directories.error());
    trust_files trust;
    if (!bundle->empty()) {
        if (auto status = trust.read(*bundle); !status) return std::unexpected(status.error());
    }
    for (auto part : *directories | std::views::split(path_list_separator)) {
        if (part.empty()) continue;
        std::error_code ec;
        fs::directory_iterator it(fs::path(part.begin(), part.end()), ec);
        if (unavailable(ec)) continue;
        for (; !ec && it != fs::directory_iterator{}; it.increment(ec)) {
            if (auto status = trust.read(it->path()); !status) return std::unexpected(status.error());
        }
        if (ec) return trust_error(ec);
    }
    return std::move(trust.certificates);
}

}
