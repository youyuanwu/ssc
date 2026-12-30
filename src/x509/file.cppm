module;
#include <cerrno>

export module ssc.x509.file;
import std;
import ssc.x509;

export namespace ssc::x509::detail {

result<std::filesystem::path> absolute_file(const std::filesystem::path& path)
{
    if (path.empty() || path.native().contains(std::filesystem::path::value_type{})) {
        return std::unexpected(error{errc::invalid_argument, "certificate file path"});
    }
    std::error_code ec;
    auto absolute = std::filesystem::absolute(path, ec);
    if (ec) return std::unexpected(error{errc::io_error, "resolve certificate file"});
    return absolute;
}

inline byte_view pem_file_content(byte_view input)
{
    if (input.size() >= 3 && input[0] == std::byte{0xef} && input[1] == std::byte{0xbb} &&
        input[2] == std::byte{0xbf}) return input.subspan(3);
    return input;
}

template<class Buffer>
result<Buffer> read_certificate_file(const std::filesystem::path& path, std::size_t maximum,
    std::error_code access_denied = errc::io_error)
{
    std::ifstream stream;
    stream.rdbuf()->pubsetbuf(nullptr, 0);
    errno = 0;
    stream.open(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        auto code = errno == EACCES || errno == EPERM ? access_denied : errc::io_error;
        return std::unexpected(error{code, "open certificate"});
    }
    const std::streamoff length = stream.tellg();
    if (length < 0) return std::unexpected(error{errc::io_error, "measure certificate"});
    if (static_cast<std::uintmax_t>(length) > maximum) {
        return std::unexpected(error{errc::limit_exceeded, "certificate input"});
    }

    Buffer input(static_cast<std::size_t>(length));
    std::span<std::byte> output;
    if constexpr (std::is_same_v<Buffer, secure_buffer>) output = input.bytes();
    else output = input;

    stream.seekg(0);
    if (!output.empty()) stream.read(reinterpret_cast<char*>(output.data()), static_cast<std::streamsize>(length));
    // Never parse a truncated prefix if the file changed since tellg().
    if (!stream || stream.peek() != std::ifstream::traits_type::eof() || stream.bad()) {
        return std::unexpected(error{errc::io_error, "read certificate"});
    }
    return input;
}

}
