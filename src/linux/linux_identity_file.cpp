module;
#include <cerrno>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

module ssc.x509.file;
import std;
import ssc.x509;

namespace ssc::x509::detail {

namespace fs = std::filesystem;

const error_source file_error_source = error_source::posix;
const fs::path::value_type path_list_separator = ':';

result<fs::path::string_type> path_setting(const char* variable, const char* fallback)
{
    const char* value = secure_getenv(variable);
    return std::string(value ? value : fallback);
}

std::error_code last_file_error() noexcept
{
    return {errno, std::generic_category()};
}

result<fs::path> identity_file_path(const fs::path& path)
{
    return absolute_file(path);
}

static result<void> write_private_file(int file, byte_view data)
{
    struct stat info{};
    if (::fstat(file, &info)) return file_error("check identity file permissions");
    if (info.st_uid != ::geteuid() || (info.st_mode & 0777) != 0600) {
        return std::unexpected(error{store_errc::access_denied, "identity file permissions"});
    }
    while (!data.empty()) {
        auto count = ::write(file, data.data(), data.size());
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return file_error("write identity file");
        if (!count) return std::unexpected(error{errc::io_error, "short identity file write"});
        data = data.subspan(static_cast<std::size_t>(count));
    }
    if (::fsync(file)) return file_error("flush identity file");
    return {};
}

result<void> publish_identity_file(const fs::path& path, const fs::path& temporary, byte_view data)
{
    auto name = path.filename();
    auto staging = temporary.filename();
    int dir = ::open(path.parent_path().c_str(), O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return file_error("open identity file directory");
    auto status = [&]() -> result<void> {
        int file = ::openat(dir, staging.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (file < 0) return file_error("create temporary identity file");
        auto written = write_private_file(file, data);
        if (::close(file)) written = file_error("close identity file");
        if (written && ::renameat2(dir, staging.c_str(), dir, name.c_str(), RENAME_NOREPLACE) == 0) return {};
        if (written) written = file_error("publish identity file");
        if (::unlinkat(dir, staging.c_str(), 0)) return file_error("remove temporary identity file");
        return written;
    }();
    if (::close(dir)) return file_error("close identity file directory");
    return status;
}

}
