#include <ssc/core.hpp>
#include "../src/random.hpp"

import std;
import boost.ut;

int main()
{
    using namespace boost::ut;
    using namespace std::string_view_literals;

    "secure_storage_moves_and_preserves_binary_data"_test = [] {
        ssc::secure_string secret("a\0b"sv);
        ssc::secure_string destination("old");
        destination = std::move(secret);
        expect(destination.view() == "a\0b"sv);
        expect(secret.view().empty());

        ssc::secure_buffer data(2);
        data.bytes()[0] = std::byte{1};
        data.bytes()[1] = std::byte{2};
        data.resize(1);
        data.resize(2);
        const std::array expected{std::byte{1}, std::byte{0}};
        expect(ssc::fixed_time_equals(data.bytes(), expected));
        expect(!ssc::fixed_time_equals(data.bytes(), {}));
        data.resize(0);
        expect(ssc::fixed_time_equals(data.bytes(), {}));
    };

    "erase_only_the_requested_range"_test = [] {
        ssc::bytes data(4, std::byte{1});
        auto original = data;
        ssc::secure_erase(std::span(data).subspan(1, 2));
        expect(!ssc::fixed_time_equals(data, original));
        expect(data == ssc::bytes{std::byte{1}, {}, {}, std::byte{1}});
    };

    "random_failure_wipes_partial_output"_test = [] {
        ssc::bytes data(4, std::byte{42});
        auto status = ssc::detail::fill_random(data, [](auto remaining) -> ssc::result<std::size_t> {
            if (remaining.size() == 4) {
                remaining.front() = std::byte{17};
                return 1;
            }
            return std::unexpected(ssc::error{ssc::errc::random_failure, "test"});
        });
        expect(!status && status.error().code == ssc::errc::random_failure);
        expect(data == ssc::bytes(4));
    };

    "os_random_fills_buffer"_test = [] {
        ssc::secure_buffer data(32);
        expect(ssc::random::fill({}).has_value());
        expect(ssc::random::fill(data.bytes()).has_value());
    };
}
