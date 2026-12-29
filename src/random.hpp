#pragma once

#ifndef SSC_BUILD_MODULES
#include <ssc/core.hpp>
#endif

namespace ssc::detail {

template<class Read>
result<void> fill_random(std::span<std::byte> output, Read read) noexcept
{
    auto remaining = output;
    while (!remaining.empty()) {
        auto count = read(remaining);
        if (!count || *count == 0 || *count > remaining.size()) {
            secure_erase(output);
            return std::unexpected(count ? error{errc::random_failure, "random::fill"} : count.error());
        }
        remaining = remaining.subspan(*count);
    }
    return {};
}

}
