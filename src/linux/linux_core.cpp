#include <cerrno>
#include <string.h>
#include <sys/random.h>

import std;
import ssc.core;
import ssc.core.random;

namespace ssc {

void secure_erase(std::span<std::byte> buffer) noexcept
{
    if (!buffer.empty()) explicit_bzero(buffer.data(), buffer.size());
}

result<void> random::fill(std::span<std::byte> output) noexcept
{
    return detail::fill_random(output, [](std::span<std::byte> buffer) -> result<std::size_t> {
        ssize_t n;
        do {
            n = getrandom(buffer.data(), buffer.size(), 0);
        } while (n < 0 && errno == EINTR);
        if (n < 0) {
            return std::unexpected(error{errc::random_failure, "getrandom",
                error_source::posix, static_cast<unsigned>(errno)});
        }
        return static_cast<std::size_t>(n);
    });
}

}
