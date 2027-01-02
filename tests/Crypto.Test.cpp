import std;
import ssc.crypto;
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

template<class T>
static bool failed_with(const result<T>& value, std::error_code code)
{
    return !value && value.error().code == code;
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

    "persisted_keys_require_valid_explicit_storage_without_fallback"_test = [] {
        using namespace std::string_view_literals;
        constexpr auto user = key_storage_location::current_user;
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            expect(failed_with(private_key::open_persisted(ctx, user, ""), ssc::errc::invalid_argument));
            expect(failed_with(private_key::open_persisted(ctx, user, "a\0b"sv), ssc::errc::invalid_argument));
            expect(failed_with(private_key::open_persisted(ctx, user, std::string(1025, 'a')), ssc::errc::limit_exceeded));
            expect(failed_with(private_key::open_persisted(ctx, static_cast<key_storage_location>(-1), "test"),
                ssc::errc::invalid_argument));
            expect(failed_with(private_key::create_persisted_rsa(ctx, user, "", 1024), key_errc::invalid_key_size));
            expect(failed_with(private_key::create_persisted_ec(ctx, user, "", static_cast<ec_curve>(-1)),
                key_errc::unsupported_curve));
            if (choice == provider::openssl) {
                expect(failed_with(private_key::open_persisted(ctx, user, "test"), ssc::errc::not_supported));
                expect(failed_with(private_key::create_persisted_rsa(ctx, user, "test", 2048), ssc::errc::not_supported));
            } else {
                expect(failed_with(private_key::open_persisted(ctx, user, "\xff"), ssc::errc::invalid_argument));
                auto long_name = std::string(258, 'a') + "\xf0\x9f\x8c\x8e";
                expect(failed_with(private_key::open_persisted(ctx, user, long_name), ssc::errc::limit_exceeded));
            }
        }
    };

    "ephemeral_signers_export_independent_public_keys"_test = [] {
        using namespace std::string_view_literals;
        static_assert(!std::is_copy_constructible_v<private_key>);
        constexpr auto rsa = signature_scheme::rsa_pss_sha256;
        constexpr auto ec = signature_scheme::ecdsa_p256_sha256;
        const auto message = as_bytes("a\0bc"sv);
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            for (auto scheme : {rsa, ec}) {
                auto generate = [&] {
                    return scheme == rsa ? private_key::generate_rsa(ctx, 2048)
                                         : private_key::generate_ec(ctx, ec_curve::nist_p256);
                };
                auto other = scheme == rsa ? ec : rsa;
                bytes signature;
                auto key = [&] {
                    auto original = generate().value();
                    auto signer = std::move(original);
                    expect(failed_with(original.delete_persisted(), ssc::errc::invalid_state));
                    expect(failed_with(signer.delete_persisted(), ssc::errc::not_supported));
                    expect(failed_with(signer.export_unencrypted_pkcs8(), key_errc::key_not_exportable));
                    expect(failed_with(signer.export_unencrypted_pkcs8_pem(), key_errc::key_not_exportable));
                    expect(failed_with(original.sign(scheme, message), ssc::errc::invalid_state));
                    expect(failed_with(original.public_key(), ssc::errc::invalid_state));
                    expect(failed_with(signer.sign(other, message), key_errc::incompatible_key));
                    signature = signer.sign(scheme, message).value();
                    auto empty = signer.sign(scheme, {}).value();
                    auto pub = signer.public_key().value();
                    expect(pub.verify(scheme, {}, empty).value());
                    if (scheme == rsa) {
                        constexpr auto pkcs1 = signature_scheme::rsa_pkcs1_sha256;
                        auto classic = signer.sign(pkcs1, message).value();
                        expect(pub.verify(pkcs1, message, classic).value());
                        expect(!pub.verify(rsa, message, classic).value());
                        expect(!pub.verify(pkcs1, message, signature).value());
                    }
                    return pub;
                }();
                expect(key.selected_provider() == choice);
                expect(key.key_size().value() == (scheme == rsa ? 2048u : 256u));
                expect(key.export_subject_public_key_info_pem().value().starts_with("-----BEGIN PUBLIC KEY-----\n"));
                auto value = key.encoded_key_value().value();
                expect(!value.empty() && std::ranges::ends_with(key.export_subject_public_key_info(), value));
                auto parameters = key.encoded_parameters().value();
                expect(parameters && hex(*parameters) == (scheme == rsa ? "0500" : "06082a8648ce3d030107"));
                expect(key.verify(scheme, message, signature).value());
                expect(!key.verify(scheme, as_bytes("a"), signature).value());
                expect(!key.verify(scheme, message, {}).value());
                if (scheme == rsa) {
                    auto outside_modulus = key.verify(scheme, message, bytes(signature.size(), std::byte{0xff}));
                    expect(outside_modulus && !*outside_modulus);
                }
                expect(failed_with(key.verify(other, message, signature), key_errc::incompatible_key));
                auto wrong = generate().value().public_key().value();
                expect(!wrong.verify(scheme, message, signature).value());
                signature.back() ^= std::byte{1};
                expect(!key.verify(scheme, message, signature).value());
                signature.push_back(std::byte{});
                expect(!key.verify(scheme, message, signature).value());
            }
        }
    };

    "pkcs8_is_explicit_and_round_trips_across_providers"_test = [] {
        using enum signature_scheme;
        constexpr auto pkcs8 = private_key_format::pkcs8;
        constexpr auto allow = key_export_policy::exportable;
        for (auto source : {provider::cng, provider::openssl}) {
            if (!provider_context::available(source)) continue;
            auto ctx = provider_context::create(source).value();
            for (auto scheme : {rsa_pss_sha256, ecdsa_p256_sha256}) {
                auto original = scheme == rsa_pss_sha256 ? private_key::generate_rsa(ctx, 2048, allow).value()
                    : private_key::generate_ec(ctx, ec_curve::nist_p256, allow).value();
                auto pub = original.public_key().value();
                auto encoded = original.export_unencrypted_pkcs8().value();
                auto pem = original.export_unencrypted_pkcs8_pem().value();
                std::string_view text(reinterpret_cast<const char*>(pem.bytes().data()), pem.bytes().size());
                expect(text.starts_with("-----BEGIN PRIVATE KEY-----\n") && text.ends_with("\n-----END PRIVATE KEY-----"));
                auto lines = text.substr(text.find('\n') + 1);
                while (!lines.starts_with("-----END")) {
                    auto end = lines.find('\n');
                    expect(end > 0 && end <= 64) << fatal;
                    lines.remove_prefix(end + 1);
                    expect(end == 64 || lines.starts_with("-----END"));
                }
                for (auto target : {provider::cng, provider::openssl}) {
                    if (!provider_context::available(target)) continue;
                    auto dst = provider_context::create(target).value();
                    auto from_pem = private_key::import_from_pem(dst, text).value();
                    expect(std::ranges::equal(from_pem.public_key().value().export_subject_public_key_info(),
                        pub.export_subject_public_key_info()));
                    expect(failed_with(from_pem.export_unencrypted_pkcs8_pem(), key_errc::key_not_exportable));
                    auto restored = private_key::import_unencrypted_der(dst, pkcs8, encoded.bytes()).value();
                    expect(failed_with(restored.export_unencrypted_pkcs8(), key_errc::key_not_exportable));
                    auto key = restored.public_key().value();
                    expect(key.selected_provider() == target);
                    expect(std::ranges::equal(key.export_subject_public_key_info(), pub.export_subject_public_key_info()));
                    auto message = as_bytes("PKCS#8 interchange");
                    auto sig = restored.sign(scheme, message).value();
                    expect(pub.verify(scheme, message, sig).value());
                    auto copy = private_key::import_unencrypted_der(dst, pkcs8, encoded.bytes(), allow).value();
                    expect(copy.export_unencrypted_pkcs8().has_value());
                }
                auto other = scheme == rsa_pss_sha256 ? private_key_format::rsa_pkcs1 : private_key_format::ec_sec1;
                expect(failed_with(private_key::import_unencrypted_der(ctx, other, encoded.bytes()),
                    key_errc::invalid_key_encoding));
                auto size = encoded.bytes().size();
                expect(failed_with(private_key::import_unencrypted_der(ctx, pkcs8, encoded.bytes().first(size - 1)),
                    key_errc::invalid_key_encoding));
                encoded.resize(size + 1);
                expect(failed_with(private_key::import_unencrypted_der(ctx, pkcs8, encoded.bytes()),
                    key_errc::invalid_key_encoding));
            }
        }
    };

    "encrypted_pkcs8_exchanges_exact_password_bytes_across_providers"_test = [] {
        using namespace std::string_view_literals;
        constexpr auto allow = key_export_policy::exportable;
        for (auto source : {provider::cng, provider::openssl}) {
            if (!provider_context::available(source)) continue;
            auto ctx = provider_context::create(source).value();
            for (bool rsa : {false, true}) {
                auto key = rsa ? private_key::generate_rsa(ctx, 2048, allow).value()
                               : private_key::generate_ec(ctx, ec_curve::nist_p256, allow).value();
                auto spki = key.public_key().value().export_subject_public_key_info();
                auto password = rsa ? as_bytes("a\0b\xff"sv) : byte_view{};
                auto der = key.export_encrypted_pkcs8(password, 2048).value();
                auto other = key.export_encrypted_pkcs8(password, 2048).value();
                expect(!std::ranges::equal(der.bytes(), other.bytes()));
                auto pem = key.export_encrypted_pkcs8_pem(password, 2048).value();
                std::string_view text(reinterpret_cast<const char*>(pem.bytes().data()), pem.bytes().size());
                expect(text.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n") &&
                    text.ends_with("\n-----END ENCRYPTED PRIVATE KEY-----"));
                expect(failed_with(private_key::import_from_pem(text), key_errc::invalid_key_encoding));
                for (auto target : {provider::cng, provider::openssl}) {
                    if (!provider_context::available(target)) continue;
                    auto dst = provider_context::create(target).value();
                    auto imported = private_key::import_encrypted_pkcs8(dst, password, der.bytes()).value();
                    expect(std::ranges::equal(imported.public_key().value().export_subject_public_key_info(), spki));
                    expect(failed_with(imported.export_encrypted_pkcs8(password, 2048), key_errc::key_not_exportable));
                    expect(failed_with(imported.export_unencrypted_pkcs8(), key_errc::key_not_exportable));
                    auto copy = private_key::import_from_encrypted_pem(dst, text, password, allow).value();
                    expect(std::ranges::equal(copy.public_key().value().export_subject_public_key_info(), spki));
                    expect(copy.export_encrypted_pkcs8_pem(password, 2048).has_value());
                    expect(failed_with(private_key::import_encrypted_pkcs8(dst, as_bytes("a"), der.bytes()),
                        key_errc::key_decryption_failed));
                }
            }
        }
    };

    "encrypted_pkcs8_bounds_kdf_work_and_requires_one_supported_envelope"_test = [] {
        auto key = private_key::generate_ec(ec_curve::nist_p256, key_export_policy::exportable).value();
        expect(failed_with(key.export_encrypted_pkcs8({}, 0), ssc::errc::invalid_argument));
        expect(failed_with(key.export_encrypted_pkcs8({}, -1), ssc::errc::invalid_argument));
        expect(failed_with(key.export_encrypted_pkcs8({}, 1'000'001), ssc::errc::limit_exceeded));
        auto low = key.export_encrypted_pkcs8({}, 1).value();
        expect(private_key::import_encrypted_pkcs8({}, low.bytes()).has_value());
        auto one = std::ranges::search(low.bytes(), as_bytes("\x02\x01\x01\x30"));
        expect(!one.empty()) << fatal;
        one[2] = std::byte{};
        expect(failed_with(private_key::import_encrypted_pkcs8({}, low.bytes()), key_errc::invalid_key_encoding));
        one[2] = std::byte{1};
        auto prf = std::ranges::search(low.bytes(), as_bytes("\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09"));
        expect(!prf.empty()) << fatal;
        prf.back() = std::byte{0x0a};
        expect(failed_with(private_key::import_encrypted_pkcs8({}, low.bytes()), ssc::errc::not_supported));
        auto der = key.export_encrypted_pkcs8({}, 1'000'000).value();
        expect(private_key::import_encrypted_pkcs8({}, der.bytes()).has_value());
        auto count = std::ranges::search(der.bytes(), as_bytes("\x02\x03\x0f\x42\x40"));
        expect(!count.empty()) << fatal;
        count.back() = std::byte{0x41};
        expect(failed_with(private_key::import_encrypted_pkcs8({}, der.bytes()), ssc::errc::limit_exceeded));
        count.back() = std::byte{0x40};
        auto aes = std::ranges::search(der.bytes(), as_bytes("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a"));
        expect(!aes.empty()) << fatal;
        aes.back() = std::byte{0x02};
        expect(failed_with(private_key::import_encrypted_pkcs8({}, der.bytes()), ssc::errc::not_supported));
        der.resize(der.bytes().size() + 1);
        expect(failed_with(private_key::import_encrypted_pkcs8({}, der.bytes()), key_errc::invalid_key_encoding));
        expect(failed_with(private_key::import_encrypted_pkcs8({}, bytes(16385)), ssc::errc::limit_exceeded));
        expect(failed_with(private_key::import_from_encrypted_pem(std::string(32769, ' '), {}), ssc::errc::limit_exceeded));
    };

    "key_import_rejects_invalid_framing_and_excess_input"_test = [] {
        for (auto text : {"-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----",
                          "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAQID\n-----END ENCRYPTED PRIVATE KEY-----",
                          "-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----",
                          "-----BEGIN EC PRIVATE KEY-----\nAB==\n-----END EC PRIVATE KEY-----"}) {
            expect(failed_with(private_key::import_from_pem(text), key_errc::invalid_key_encoding));
        }
        expect(failed_with(private_key::import_unencrypted_der(private_key_format::pkcs8, bytes(16385)),
            ssc::errc::limit_exceeded));
        expect(failed_with(private_key::import_from_pem(std::string(32769, ' ')), ssc::errc::limit_exceeded));
        expect(failed_with(private_key::generate_ec(ec_curve::nist_p256, static_cast<key_export_policy>(99)),
            ssc::errc::invalid_argument));
    };

    "signing_profiles_are_explicit_and_ecdsa_requires_der"_test = [] {
        expect(failed_with(private_key::generate_rsa(1024), key_errc::invalid_key_size));
        expect(failed_with(private_key::generate_ec(static_cast<ec_curve>(99)), key_errc::unsupported_curve));
        auto signer = private_key::generate_ec(ec_curve::nist_p256).value();
        auto key = signer.public_key().value();
        auto invalid = static_cast<signature_scheme>(99);
        expect(failed_with(signer.sign(invalid, {}), key_errc::invalid_signature_scheme));
        expect(failed_with(key.verify(invalid, {}, {}), key_errc::invalid_signature_scheme));
        constexpr auto scheme = signature_scheme::ecdsa_p256_sha256;
        auto signature = signer.sign(scheme, {}).value();
        expect(signature.front() == std::byte{0x30});
        signature.insert(signature.begin() + 1, std::byte{0x81});
        expect(!key.verify(scheme, {}, signature).value());
        expect(!key.verify(scheme, {}, bytes(64)).value());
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
            auto mac512 = hmac_sha512(*ctx, bytes(20, std::byte{0x0b}), as_bytes("Hi There"));
            expect(mac512 && hex(*mac512) ==
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
                "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
            auto empty512 = hmac_sha512(*ctx, {}, {});
            expect(empty512 && hex(*empty512) ==
                "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac673"
                "0c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47");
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
