#include <ssc/crypto.hpp>

import std;
import boost.ut;

using namespace ssc;
using namespace ssc::crypto;

static byte_view as_bytes(std::string_view text)
{
    return std::as_bytes(std::span(text));
}

static std::string hex(byte_view data)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    for (auto b : data) {
        auto value = std::to_integer<unsigned>(b);
        result += digits[value >> 4];
        result += digits[value & 15];
    }
    return result;
}

int main()
{
    using namespace boost::ut;

    "provider_selection_never_falls_back"_test = [] {
        auto ctx = provider_context::create();
        expect(ctx && ctx->selected_provider() == (TEST_CNG ? provider::cng : provider::openssl));
        for (auto choice : {provider::cng, provider::openssl}) {
            const bool enabled = choice == provider::cng ? TEST_CNG : TEST_OPENSSL;
            auto selected = provider_context::create(choice);
            expect(provider_context::available(choice) == enabled);
            if (enabled) {
                expect(selected && selected->selected_provider() == choice);
            } else {
                expect(!selected && selected.error().code == ssc::errc::not_supported);
            }
        }
    };

    "unknown_algorithm_is_not_substituted"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto invalid = static_cast<hash_algorithm>(-1);
            auto value = hash(ctx, invalid, {});
            auto stream = hasher::create(ctx, invalid);
            expect(!value && value.error().code == crypto::errc::invalid_hash_algorithm);
            expect(!stream && stream.error().code == crypto::errc::invalid_hash_algorithm);
        }
    };

    "sha2_and_hmac_known_answers"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice);
            expect(ctx.has_value()) << fatal;
            auto check = [&](hash_algorithm algorithm, byte_view data, std::string_view expected) {
                auto value = hash(*ctx, algorithm, data);
                expect(value.has_value()) << fatal;
                expect(value->algorithm == algorithm);
                expect(hex(value->value) == expected);
            };
            check(hash_algorithm::sha256, {},
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
            check(hash_algorithm::sha256, as_bytes("abc"),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            check(hash_algorithm::sha384, as_bytes("abc"),
                "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                "8086072ba1e7cc2358baeca134c825a7");
            check(hash_algorithm::sha512, as_bytes("abc"),
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

            // RFC 4231, test case 1.
            auto mac = hmac_sha256(*ctx, bytes(20, std::byte{0x0b}), as_bytes("Hi There"));
            expect(mac && hex(*mac) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
            auto empty = hmac_sha256(*ctx, {}, {});
            expect(empty && hex(*empty) == "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad");
        }
    };

    "finish_and_reset_reuses_the_selected_algorithm"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            for (auto algorithm : {hash_algorithm::sha256, hash_algorithm::sha384, hash_algorithm::sha512}) {
                auto stream = hasher::create(ctx, algorithm).value();
                for (std::string_view message : {"abc", "", "", "different"}) {
                    auto input = as_bytes(message);
                    expect(stream.update(input.first(input.size() / 2)).has_value());
                    expect(stream.update(input.subspan(input.size() / 2)).has_value());
                    auto value = stream.finish_and_reset();
                    auto expected = hash(ctx, algorithm, input);
                    expect(value && expected && *value == *expected);
                }
                auto final = stream.finish();
                expect(final && *final == hash(ctx, algorithm, {}).value());
                auto consumed = stream.finish_and_reset();
                expect(!consumed && consumed.error().code == ssc::errc::invalid_state);
            }
        }
    };

    "streaming_hash_is_single_use"_test = [] {
        using namespace std::string_view_literals;
        const auto input = as_bytes("a\0bc"sv);
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice);
            expect(ctx.has_value()) << fatal;
            auto initial = hasher::create(*ctx, hash_algorithm::sha256);
            expect(initial.has_value()) << fatal;
            expect(initial->update(input.first(2)).has_value());
            auto stream = std::move(*initial);
            expect(!initial->finish());
            expect(stream.update({}).has_value());
            expect(stream.update(input.subspan(2)).has_value());
            auto value = stream.finish();
            auto expected = hash(*ctx, hash_algorithm::sha256, input);
            expect(value && expected && *value == *expected);
            auto again = stream.finish();
            expect(!again && again.error().code == ssc::errc::invalid_state);
            expect(!stream.update({}));
        }
    };
}
