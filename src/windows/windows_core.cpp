import std;
import ssc.core;
import ssc.core.random;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc {

void secure_erase(std::span<std::byte> buffer) noexcept
{
    if (!buffer.empty()) SecureZeroMemory(buffer.data(), buffer.size());
}

result<void> random::fill(std::span<std::byte> output) noexcept
{
    return detail::fill_random(output, [](std::span<std::byte> buffer) -> result<std::size_t> {
        auto status = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(buffer.data()),
            static_cast<ULONG>(buffer.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            return std::unexpected(error{errc::random_failure, "BCryptGenRandom",
                error_source::bcrypt, static_cast<ULONG>(status)});
        }
        return buffer.size();
    });
}

}
