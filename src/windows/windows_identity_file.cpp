module ssc.x509.file;
import std;
import ssc.x509;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

namespace fs = std::filesystem;

const error_source file_error_source = error_source::win32;
const fs::path::value_type path_list_separator = L';';

result<fs::path::string_type> path_setting(const char* variable, const char* fallback)
{
    auto name = fs::path(variable).native();
    std::wstring value(32767, L'\0');
    SetLastError(0);
    DWORD length = GetEnvironmentVariableW(name.c_str(), value.data(), static_cast<DWORD>(value.size()));
    if (!length) {
        auto code = GetLastError();
        if (code == ERROR_ENVVAR_NOT_FOUND) return fs::path(fallback).native();
        if (code) return std::unexpected(error{errc::io_error, "GetEnvironmentVariableW", error_source::win32, code});
    }
    if (length >= value.size()) return std::unexpected(error{errc::limit_exceeded, "environment path"});
    value.resize(length);
    return value;
}

std::error_code last_file_error() noexcept
{
    return {static_cast<int>(GetLastError()), std::system_category()};
}

result<fs::path> identity_file_path(const fs::path& path)
{
    auto target = absolute_file(path);
    if (!target) return std::unexpected(target.error());
    // MSVC treats the extended prefix as the root name, leaving the drive in the relative part.
    auto relative = target->relative_path();
    if (target->native().starts_with(LR"(\\?\)") && relative.is_absolute()) relative = relative.relative_path();
    if (relative.native().contains(L':')) {
        return std::unexpected(error{errc::invalid_argument, "identity file stream"});
    }
    return target;
}

static std::wstring publication_name(const fs::path& absolute)
{
    const auto& name = absolute.native();
    if (name.size() < MAX_PATH || name.starts_with(LR"(\\?\)") || name.starts_with(LR"(\\.\)") ||
        name.starts_with(LR"(\??\)")) return name;
    if (name.starts_with(LR"(\\)")) return LR"(\\?\UNC\)" + name.substr(2);
    return LR"(\\?\)" + name;
}

result<void> publish_identity_file(const fs::path& path, const fs::path& temporary, byte_view data)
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

}
