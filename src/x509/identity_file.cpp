#ifndef _WIN32
#include <cerrno>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import ssc.x509;
import ssc.x509.file;
#ifdef _WIN32
import ssc.native.windows;
using namespace ssc::native::windows;
#endif

namespace ssc::x509 {

namespace fs = std::filesystem;

static std::unexpected<error> file_error(std::string_view operation)
{
#ifdef _WIN32
    constexpr auto source = error_source::win32;
    std::error_code ec(static_cast<int>(GetLastError()), std::system_category());
#else
    constexpr auto source = error_source::posix;
    std::error_code ec(errno, std::generic_category());
#endif
    std::error_code code = errc::io_error;
    if (ec == std::errc::file_exists) code = store_errc::already_exists;
    if (ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted) code = store_errc::access_denied;
    return std::unexpected(error{code, operation, source, static_cast<unsigned>(ec.value())});
}

#ifdef _WIN32
static std::wstring publication_name(const fs::path& absolute)
{
    const auto& name = absolute.native();
    if (name.size() < MAX_PATH || name.starts_with(LR"(\\?\)") || name.starts_with(LR"(\\.\)") ||
        name.starts_with(LR"(\??\)")) return name;
    if (name.starts_with(LR"(\\)")) return LR"(\\?\UNC\)" + name.substr(2);
    return LR"(\\?\)" + name;
}

static result<void> publish(const fs::path& path, const fs::path& temporary, byte_view data)
{
    auto name = publication_name(path);
    auto staging = publication_name(temporary);
    if (name.size() > 32767 || staging.size() > 32767) {
        return std::unexpected(error{errc::limit_exceeded, "identity file path"});
    }
    bytes storage(sizeof(FILE_RENAME_INFO) + name.size() * sizeof(wchar_t));
    auto rename = reinterpret_cast<FILE_RENAME_INFO*>(storage.data());
    rename->ReplaceIfExists = false;
    rename->FileNameLength = static_cast<DWORD>(name.size() * sizeof(wchar_t));
    std::memcpy(rename->FileName, name.c_str(), rename->FileNameLength + sizeof(wchar_t));

    // Protected DACL: only the owner has access, regardless of inherited directory permissions.
    SECURITY_ATTRIBUTES security{sizeof(security)};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)", SDDL_REVISION_1,
        &security.lpSecurityDescriptor, nullptr)) return file_error("create identity file ACL");
    std::unique_ptr<void, decltype(&LocalFree)> descriptor(security.lpSecurityDescriptor, LocalFree);
    auto file = CreateFileW(staging.c_str(), GENERIC_WRITE | DELETE, 0, &security, CREATE_NEW, 0, nullptr);
    if (file == INVALID_HANDLE_VALUE) return file_error("create temporary identity file");
    auto status = [&]() -> result<void> {
        DWORD flags = 0;
        if (!GetVolumeInformationByHandleW(file, nullptr, 0, nullptr, nullptr, &flags, nullptr, 0)) {
            return file_error("check identity file volume");
        }
        if (!(flags & FILE_PERSISTENT_ACLS)) return std::unexpected(error{errc::not_supported, "identity file ACL"});
        DWORD written = 0;
        if (!WriteFile(file, data.data(), static_cast<DWORD>(data.size()), &written, nullptr)) {
            return file_error("write identity file");
        }
        if (written != data.size()) return std::unexpected(error{errc::io_error, "short identity file write"});
        if (!FlushFileBuffers(file)) return file_error("flush identity file");
        if (!SetFileInformationByHandle(file, FileRenameInfo, rename, static_cast<DWORD>(storage.size()))) {
            return file_error("publish identity file");
        }
        return {};
    }();
    if (!status) {
        FILE_DISPOSITION_INFO remove{1};
        if (!SetFileInformationByHandle(file, FileDispositionInfo, &remove, sizeof(remove))) {
            status = file_error("remove temporary identity file");
        }
    }
    if (!CloseHandle(file)) return file_error("close identity file");
    return status;
}
#else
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

static result<void> publish(const fs::path& path, const fs::path& temporary, byte_view data)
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
#endif

static result<void> export_identity_file(const fs::path& path, auto encode)
{
    auto target = detail::absolute_file(path);
    if (!target) return std::unexpected(target.error());
    auto name = path.filename();
    if (name.empty() || name == "." || name == "..") {
        return std::unexpected(error{errc::invalid_argument, "identity file path"});
    }
#ifdef _WIN32
    // MSVC treats the extended prefix as the root name, leaving the drive in the relative part.
    auto relative = target->relative_path();
    if (target->native().starts_with(LR"(\\?\)") && relative.is_absolute()) relative = relative.relative_path();
    if (relative.native().contains(L':')) {
        return std::unexpected(error{errc::invalid_argument, "identity file stream"});
    }
#endif

    auto encoded = encode();
    if (!encoded) return std::unexpected(encoded.error());
    std::array<std::byte, 16> id;
    if (auto status = random::fill(id); !status) return status;
    auto temporary = target->parent_path() / (".ssc-" + crypto::to_hex(id) + ".tmp");
    return publish(*target, temporary, encoded->bytes());
}

result<void> certificate::export_pkcs12_file(const fs::path& path, std::string_view password) const
{
    return export_identity_file(path, [&] { return export_pkcs12(password); });
}

result<void> certificate_collection::export_pkcs12_file(const fs::path& path, std::string_view password) const
{
    return export_identity_file(path, [&] { return export_pkcs12(password); });
}

result<void> certificate::export_encrypted_pem_file(const fs::path& path, byte_view password, int iterations) const
{
    return export_identity_file(path, [&]() -> result<secure_buffer> {
        auto key = get_private_key();
        if (!key) return std::unexpected(key.error());
        auto encrypted = key->export_encrypted_pkcs8_pem(password, iterations);
        if (!encrypted) return std::unexpected(encrypted.error());
        auto pem = export_pem();
        if (!pem) return std::unexpected(pem.error());
        pem->push_back('\n');
        auto size = pem->size() + encrypted->bytes().size();
        if (size > certificate_limits{}.max_input_bytes) return std::unexpected(error{errc::limit_exceeded, "combined PEM"});
        secure_buffer combined(size);
        auto next = std::ranges::copy(std::as_bytes(std::span(*pem)), combined.bytes().begin()).out;
        std::ranges::copy(encrypted->bytes(), next);
        return combined;
    });
}

}
