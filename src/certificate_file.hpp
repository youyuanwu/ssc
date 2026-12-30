#pragma once

#include <cerrno>
#ifndef SSC_BUILD_MODULES
#include <ssc/x509.hpp>
#include <fstream>
#include <type_traits>
#endif

namespace ssc::x509::detail {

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
