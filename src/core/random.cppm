export module ssc.core.random;
import std;
import ssc.core;

export namespace ssc::detail {

template<class Read>
result<void> fill_random(std::span<std::byte> output, Read read) noexcept
{
    auto remaining = output;
    while (!remaining.empty()) {
        auto chunk = remaining.first(std::min<std::size_t>(remaining.size(), 1024 * 1024));
        auto count = read(chunk);
        if (!count || *count == 0 || *count > chunk.size()) {
            secure_erase(output);
            return std::unexpected(count ? error{errc::random_failure, "random::fill"} : count.error());
        }
        remaining = remaining.subspan(*count);
    }
    return {};
}

}
