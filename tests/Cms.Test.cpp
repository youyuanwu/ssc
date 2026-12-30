#ifdef TEST_OPENSSL
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pkcs7.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#endif

import std;
import ssc.cms;
import ssc.tests.identity;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
using namespace std::string_view_literals;
constexpr auto profile = cms::encryption_profile::rsa_oaep_sha256_aes256_cbc;
constexpr auto by_ski = cms::recipient_identifier::subject_key_identifier;

template<class T>
static T checked(result<T> value)
{
    if (!value) {
        const auto& e = value.error();
        throw std::runtime_error(std::format("{}: {} ({:#x})", e.operation, e.code.message(), e.native_code));
    }
    return std::move(*value);
}

static certificate issue(const crypto::private_key& key, key_usage_flags usage, bool ski,
    crypto::signature_scheme scheme = crypto::signature_scheme::rsa_pss_sha256)
{
    using namespace std::chrono;
    auto request = certificate_request::create("CN=SSC recipient", key, scheme).value();
    request.add_extension(key_usage{usage}, true).value();
    if (ski) {
        auto id = key.public_key().value().spki_fingerprint(crypto::hash_algorithm::sha256).value();
        request.add_extension(subject_key_identifier{id.value}, false).value();
    }
    return request.create_self_signed(sys_days{year{2025}/January/1}, sys_days{year{2030}/January/1}).value();
}

int main()
{
    using namespace boost::ut;

    "cms_single_signer_attached_and_detached_binary_exchange"_test = [] {
        using enum crypto::signature_scheme;
        using enum cms::signature_mode;
        auto data = std::as_bytes(std::span("SSC\0signed\r\nbinary\n\xff"sv));
        for (auto writer : {provider::cng, provider::openssl}) {
            if (!provider_context::available(writer)) continue;
            auto ctx = checked(provider_context::create(writer));
            auto rsa = checked(crypto::private_key::generate_rsa(ctx, 2048));
            auto ec = checked(crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256));
            for (auto scheme : {rsa_pss_sha256, rsa_pkcs1_sha256, ecdsa_p256_sha256}) {
                auto& key = scheme == ecdsa_p256_sha256 ? ec : rsa;
                auto signer = issue(key, key_usage_flags::digital_signature, false, scheme);
                auto message = checked(cms::sign(data, signer, attached, scheme));
                auto separate = checked(cms::sign(data, signer, detached, scheme));
                for (auto reader : {provider::cng, provider::openssl}) {
                    if (!provider_context::available(reader)) continue;
                    auto target = checked(provider_context::create(reader));
                    auto result = checked(cms::check_signature(target, message));
                    expect(result.signature_valid && result.scheme == scheme);
                    expect(!result.signer.has_private_key() && result.signer.selected_provider() == reader);
                    expect(std::ranges::equal(result.signer.raw_data(), signer.raw_data()));
                    expect(std::ranges::equal(result.content, data));
                    auto external = checked(cms::check_detached_signature(target, separate, data));
                    expect(external.signature_valid && external.scheme == scheme && external.content.empty());
                    expect(!checked(cms::check_detached_signature(target, separate, data.subspan(1))).signature_valid);
                    expect(!cms::check_signature(target, separate));
                    expect(!cms::check_detached_signature(target, message, data));
                    auto changed = message;
                    auto payload = std::ranges::search(changed, data);
                    expect(!payload.empty()) << fatal;
                    payload.front() ^= std::byte{1};
                    auto bad = checked(cms::check_signature(target, changed));
                    expect(!bad.signature_valid && bad.content.empty());
                    changed = message;
                    changed.back() ^= std::byte{1};
                    expect(!checked(cms::check_signature(target, changed)).signature_valid);
                }
            }
        }
    };

    "cms_rejects_unsupported_signers_parameters_and_incomplete_messages"_test = [] {
        using enum crypto::signature_scheme;
        using enum cms::signature_mode;
        auto ctx = checked(provider_context::create());
        auto key = checked(crypto::private_key::generate_rsa(ctx, 2048));
        auto signer = issue(key, key_usage_flags::digital_signature, false);
        auto data = std::as_bytes(std::span("content"sv));
        auto recipient = issue(key, key_usage_flags::key_encipherment, false);
        expect(!cms::sign(data, recipient, attached, rsa_pss_sha256));
        auto leaf = checked(certificate_loader::load(ctx, signer.raw_data()));
        auto missing = cms::sign(data, leaf, attached, rsa_pss_sha256);
        expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
        expect(!cms::sign({}, signer, attached, rsa_pss_sha256));
        expect(!cms::sign(data, signer, attached, ecdsa_p256_sha256));
        auto message = checked(cms::sign(data, signer, attached, rsa_pss_sha256));
        expect(!cms::check_signature(ctx, byte_view(message).subspan(1)));
        message.push_back(std::byte{});
        expect(!cms::check_signature(ctx, message));
        message.pop_back();
        auto changed = message;
        auto serial = checked(signer.serial_number_bytes());
        auto id = std::ranges::find_end(changed, serial);
        expect(!id.empty()) << fatal;
        id.back() ^= std::byte{1};
        expect(!cms::check_signature(ctx, changed));
        auto salt = std::ranges::find_end(message, std::as_bytes(std::span("\xa2\x03\x02\x01\x20"sv)));
        expect(!salt.empty()) << fatal;
        salt.back() = std::byte{31};
        auto unsupported = cms::check_signature(ctx, message);
        expect(!unsupported && unsupported.error().code == errc::not_supported);
        certificate_collection certificates(ctx);
        checked(certificates.add(leaf));
        expect(!cms::check_signature(ctx, checked(certificates.export_pkcs7())));

        bytes large(16 * 1024 * 1024 + 1);
        auto limit = byte_view(large).first(large.size() - 1);
        auto detached_message = checked(cms::sign(limit, signer, detached, rsa_pss_sha256));
        expect(checked(cms::check_detached_signature(ctx, detached_message, limit)).signature_valid);
        auto oversized = cms::sign(large, signer, detached, rsa_pss_sha256);
        expect(!oversized && oversized.error().code == errc::limit_exceeded);
        auto rejected = cms::check_detached_signature(ctx, detached_message, large);
        expect(!rejected && rejected.error().code == errc::limit_exceeded);
    };

#ifdef TEST_OPENSSL
    "pkcs12_exchanges_opensf_empty_password_identities_for_cms_decryption"_test = [] {
        auto ctx = checked(provider_context::create(provider::openssl));
        auto key = checked(crypto::private_key::generate_rsa(ctx, 2048, crypto::key_export_policy::exportable));
        auto cert = issue(key, key_usage_flags::key_encipherment, false);
        auto exported = checked(cert.export_pkcs12(""));
        ERR_raise(ERR_LIB_USER, 1);
        auto wrong = certificate_loader::load_pkcs12(ctx, exported.bytes(), "wrong");
        expect(!wrong && wrong.error().code == certificate_errc::pkcs12_integrity_failed);
        expect(ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_USER);
        ERR_clear_error();
        auto cursor = reinterpret_cast<const unsigned char*>(exported.bytes().data());
        std::unique_ptr<PKCS12, decltype(&PKCS12_free)> pfx(
            d2i_PKCS12(nullptr, &cursor, static_cast<long>(exported.bytes().size())), PKCS12_free);
        expect(pfx != nullptr) << fatal;
        EVP_PKEY* raw_key = nullptr;
        X509* raw_cert = nullptr;
        // LinuxCryptUtil reads with nullptr but writes with explicit empty strings.
        auto status = PKCS12_parse(pfx.get(), nullptr, &raw_key, &raw_cert, nullptr);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> native_key(raw_key, EVP_PKEY_free);
        std::unique_ptr<X509, decltype(&X509_free)> native_cert(raw_cert, X509_free);
        expect(status == 1 && native_key && native_cert) << fatal;
        pfx.reset(PKCS12_create("", "", native_key.get(), native_cert.get(), nullptr, 0, 0, 0, 0, 0));
        expect(pfx != nullptr) << fatal;
        auto size = i2d_PKCS12(pfx.get(), nullptr);
        expect(size > 0) << fatal;
        secure_buffer encoded(size);
        auto out = reinterpret_cast<unsigned char*>(encoded.bytes().data());
        expect(i2d_PKCS12(pfx.get(), &out) == size) << fatal;
        certificate_collection recipients(ctx);
        checked(recipients.add(cert));
        auto data = std::as_bytes(std::span(u"SSC test"sv));
        auto envelope = checked(cms::encrypt(data, recipients, profile));
        for (auto reader : {provider::cng, provider::openssl}) {
            if (!provider_context::available(reader)) continue;
            auto target = checked(provider_context::create(reader));
            auto identities = checked(certificate_loader::load_pkcs12(target, encoded.bytes(), ""));
            auto plain = checked(cms::decrypt(envelope, identities));
            expect(std::ranges::equal(plain.bytes(), data));
        }

        // The null encoding differs only in the MAC derivation, not in PBES2.
        expect(PKCS12_set_mac(pfx.get(), nullptr, 0, nullptr, 0, 29, EVP_sha256()) == 1) << fatal;
        expect(PKCS12_verify_mac(pfx.get(), "", 0) == 0) << fatal;
        size = i2d_PKCS12(pfx.get(), nullptr);
        expect(size > 0) << fatal;
        encoded.resize(size);
        out = reinterpret_cast<unsigned char*>(encoded.bytes().data());
        expect(i2d_PKCS12(pfx.get(), &out) == size) << fatal;
        pkcs12_loader_limits limits;
        limits.mac_iteration_limit = 29;
        ERR_raise(ERR_LIB_USER, 1);
        auto restored = checked(certificate_loader::load_pkcs12(ctx, encoded.bytes(), "", limits));
        expect(restored.at(0).has_private_key());
        expect(ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_USER);
        ERR_clear_error();
        --limits.mac_iteration_limit;
        auto denied = certificate_loader::load_pkcs12(ctx, encoded.bytes(), "", limits);
        expect(!denied && denied.error().code == errc::limit_exceeded);
    };

    "cms_compares_opensf_pkcs7_writer_and_native_cms_reader"_test = [] {
        auto ctx = provider_context::create(provider::openssl).value();
        auto key = checked(crypto::private_key::generate_rsa(ctx, 2048, crypto::key_export_policy::exportable));
        auto leaf = issue(key, key_usage_flags::key_encipherment, false);
        certificate_collection identities(ctx);
        checked(identities.add(leaf));
        auto cursor = reinterpret_cast<const unsigned char*>(leaf.raw_data().data());
        std::unique_ptr<X509, decltype(&X509_free)> cert(
            d2i_X509(nullptr, &cursor, static_cast<long>(leaf.raw_data().size())), X509_free);
        expect(cert != nullptr) << fatal;
        auto free_stack = [](STACK_OF(X509)* s) { sk_X509_free(s); };
        std::unique_ptr<STACK_OF(X509), decltype(free_stack)> targets(sk_X509_new_null(), free_stack);
        expect(targets && sk_X509_push(targets.get(), cert.get())) << fatal;
        auto data = std::as_bytes(std::span(u"SSC test"sv));
        std::unique_ptr<BIO, decltype(&BIO_free)> input(
            BIO_new_mem_buf(data.data(), static_cast<int>(data.size())), BIO_free);
        expect(input != nullptr) << fatal;
        std::unique_ptr<PKCS7, decltype(&PKCS7_free)> legacy(
            PKCS7_encrypt(targets.get(), input.get(), EVP_aes_256_cbc(), 0), PKCS7_free);
        expect(legacy != nullptr) << fatal;
        auto length = i2d_PKCS7(legacy.get(), nullptr);
        expect(length > 0) << fatal;
        bytes encoded(length);
        auto out = reinterpret_cast<unsigned char*>(encoded.data());
        expect(i2d_PKCS7(legacy.get(), &out) == length) << fatal;
        auto rejected = cms::decrypt(encoded, identities);
        expect(!rejected && rejected.error().code == errc::not_supported);

        auto secret = checked(key.export_unencrypted_pkcs8());
        cursor = reinterpret_cast<const unsigned char*>(secret.bytes().data());
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> native(
            d2i_AutoPrivateKey(nullptr, &cursor, static_cast<long>(secret.bytes().size())), EVP_PKEY_free);
        expect(native != nullptr) << fatal;
        encoded = checked(cms::encrypt(data, identities, profile));
        cursor = reinterpret_cast<const unsigned char*>(encoded.data());
        std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> message(
            d2i_CMS_ContentInfo(nullptr, &cursor, static_cast<long>(encoded.size())), CMS_ContentInfo_free);
        std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), BIO_free);
        expect(message && output) << fatal;
        expect(CMS_decrypt(message.get(), native.get(), cert.get(), nullptr, output.get(), CMS_BINARY) == 1) << fatal;
        char* content = nullptr;
        auto size = BIO_get_mem_data(output.get(), &content);
        expect(size == static_cast<long>(data.size()) && std::memcmp(content, data.data(), data.size()) == 0);

        auto signing = issue(key, key_usage_flags::digital_signature, false);
        cursor = reinterpret_cast<const unsigned char*>(signing.raw_data().data());
        cert.reset(d2i_X509(nullptr, &cursor, static_cast<long>(signing.raw_data().size())));
        expect(cert && BIO_reset(input.get()) == 1) << fatal;
        legacy.reset(PKCS7_sign(cert.get(), native.get(), nullptr, input.get(), 0));
        expect(legacy != nullptr) << fatal;
        length = i2d_PKCS7(legacy.get(), nullptr);
        expect(length > 0) << fatal;
        encoded.resize(length);
        out = reinterpret_cast<unsigned char*>(encoded.data());
        expect(i2d_PKCS7(legacy.get(), &out) == length) << fatal;
        auto attributes = cms::check_signature(ctx, encoded);
        expect(!attributes && attributes.error().code == errc::not_supported);
        for (auto scheme : {crypto::signature_scheme::rsa_pss_sha256, crypto::signature_scheme::rsa_pkcs1_sha256}) {
            encoded = checked(cms::sign(data, signing, cms::signature_mode::attached, scheme));
            cursor = reinterpret_cast<const unsigned char*>(encoded.data());
            message.reset(d2i_CMS_ContentInfo(nullptr, &cursor, static_cast<long>(encoded.size())));
            expect(message && CMS_verify(message.get(), nullptr, nullptr, nullptr, nullptr,
                CMS_BINARY | CMS_NO_SIGNER_CERT_VERIFY) == 1);
        }
    };
#endif

    "cms_binary_multiple_recipients_rotation_and_cross_provider_exchange"_test = [] {
        auto data = std::as_bytes(std::span("A\0\r\nB\n\xff"sv));
        auto first = crypto::private_key::generate_rsa(2048, crypto::key_export_policy::exportable).value();
        auto second = crypto::private_key::generate_rsa(2048, crypto::key_export_policy::exportable).value();
        auto a = issue(first, key_usage_flags::key_encipherment, true);
        auto b = issue(second, key_usage_flags::key_encipherment, true);
        for (auto writer : {provider::cng, provider::openssl}) {
            if (!provider_context::available(writer)) continue;
            auto ctx = provider_context::create(writer).value();
            certificate_collection recipients(ctx);
            checked(recipients.add(certificate_loader::load(ctx, a.raw_data()).value()));
            checked(recipients.add(certificate_loader::load(ctx, b.raw_data()).value()));
            for (auto id : {cms::recipient_identifier::issuer_and_serial_number, by_ski}) {
                auto encoded = checked(cms::encrypt(data, recipients, profile, id));
                auto missing = cms::decrypt(encoded, recipients);
                expect(!missing && missing.error().code == cms::errc::recipient_not_found);
                for (auto reader : {provider::cng, provider::openssl}) {
                    if (!provider_context::available(reader)) continue;
                    auto target = provider_context::create(reader).value();
                    for (bool use_first : {true, false}) {
                        auto der = (use_first ? first : second).export_unencrypted_pkcs8().value();
                        auto key = crypto::private_key::import_unencrypted_der(target, crypto::private_key_format::pkcs8,
                            der.bytes()).value();
                        auto leaf = certificate_loader::load(target, (use_first ? a : b).raw_data()).value();
                        certificate_collection identities(target);
                        auto rotated = issue(key, key_usage_flags::key_encipherment, false);
                        checked(identities.add(rotated));
                        expect(!cms::decrypt(encoded, identities));
                        checked(identities.add(leaf.copy_with_private_key(key).value()));
                        auto plain = checked(cms::decrypt(encoded, identities));
                        expect(std::ranges::equal(plain.bytes(), data));
                    }
                }
            }
        }
    };

    "cms_requires_the_matching_key_even_for_empty_content_and_retries_rotated_identities"_test = [] {
        auto key = checked(crypto::private_key::generate_rsa(2048, crypto::key_export_policy::exportable));
        auto leaf = issue(key, key_usage_flags::key_encipherment, true);
        auto secret = checked(key.export_unencrypted_pkcs8());
        bytes large(32769);
        for (std::size_t i = 0; i < large.size(); ++i) large[i] = static_cast<std::byte>(i % 251);
        for (auto reader : {provider::cng, provider::openssl}) {
            if (!provider_context::available(reader)) continue;
            auto ctx = provider_context::create(reader).value();
            auto valid = checked(crypto::private_key::import_unencrypted_der(ctx,
                crypto::private_key_format::pkcs8, secret.bytes()));
            auto wrong = checked(crypto::private_key::generate_rsa(ctx, 2048));
            auto public_only = checked(certificate_loader::load(ctx, leaf.raw_data()));
            auto good = checked(public_only.copy_with_private_key(valid));
            auto stale = checked(with_subject_key(ctx, public_only, wrong).copy_with_private_key(wrong));
            for (auto writer : {provider::cng, provider::openssl}) {
                if (!provider_context::available(writer)) continue;
                auto source = provider_context::create(writer).value();
                certificate_collection recipients(source);
                checked(recipients.add(checked(certificate_loader::load(source, leaf.raw_data()))));
                for (auto data : {byte_view{}, byte_view(large)}) {
                    auto encoded = checked(cms::encrypt(data, recipients, profile, by_ski));
                    certificate_collection snapshot(ctx);
                    checked(snapshot.add(stale));
#ifdef TEST_OPENSSL
                    if (reader == provider::openssl) ERR_raise(ERR_LIB_USER, 1);
#endif
                    auto denied = cms::decrypt(encoded, snapshot);
                    expect(!denied) << fatal;
                    expect(denied.error().code == cms::errc::decryption_failed)
                        << std::format("{}: {:#x}", denied.error().operation, denied.error().native_code);
#ifdef TEST_OPENSSL
                    if (reader == provider::openssl) {
                        expect(ERR_GET_LIB(ERR_peek_last_error()) == ERR_LIB_USER) << "caller error queue changed";
                        ERR_clear_error();
                    }
#endif
                    checked(snapshot.add(good));
                    expect(std::ranges::equal(checked(cms::decrypt(encoded, snapshot)).bytes(), data));
                }
            }
        }
    };

    "cms_skips_an_unreadable_identifier_but_reports_it_if_no_identity_works"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            auto key = checked(crypto::private_key::generate_rsa(ctx, 2048));
            auto good = issue(key, key_usage_flags::key_encipherment, true);
            auto other = issue(key, key_usage_flags::key_encipherment, true);
            auto der = other.export_der();
            auto extension = checked(other.find_extension(subject_key_identifier::oid)).value();
            auto slot = std::ranges::search(der, extension.value);
            expect(!slot.empty()) << fatal;
            // Only break the SKI value's tag. This fixture is for lookup, not trust.
            slot.front() = std::byte{0x0c};
            auto bad = checked(checked(certificate_loader::load(ctx, der)).copy_with_private_key(key));
            certificate_collection recipients(ctx);
            checked(recipients.add(good));
            auto data = std::as_bytes(std::span("rotation"sv));
            auto encoded = checked(cms::encrypt(data, recipients, profile, by_ski));
            certificate_collection snapshot(ctx);
            checked(snapshot.add(bad));
            auto error = cms::decrypt(encoded, snapshot);
            expect(!error && error.error().code == certificate_errc::invalid_extension);
            checked(snapshot.add(good));
            expect(std::ranges::equal(checked(cms::decrypt(encoded, snapshot)).bytes(), data));
            checked(recipients.add(bad));
            expect(std::ranges::equal(checked(cms::decrypt(encoded, recipients)).bytes(), data));
        }
    };

    "cms_rejects_incompatible_recipients_and_invalid_envelopes"_test = [] {
        for (auto choice : {provider::cng, provider::openssl}) {
            if (!provider_context::available(choice)) continue;
            auto ctx = provider_context::create(choice).value();
            certificate_collection identities(ctx);
            expect(!cms::encrypt({}, identities, profile));
            auto key = crypto::private_key::generate_rsa(ctx, 2048).value();
            auto leaf = issue(key, key_usage_flags::key_encipherment, false);
            checked(identities.add(leaf));
            expect(!cms::encrypt({}, identities, profile, by_ski));
            auto empty = checked(cms::encrypt({}, identities, profile));
            expect(checked(cms::decrypt(empty, identities)).bytes().empty());
            auto encoded = checked(cms::encrypt(std::as_bytes(std::span("abc"sv)), identities, profile));
            auto wrong_mgf = encoded;
            auto hash = std::as_bytes(std::span("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"sv));
            auto mgf_hash = std::ranges::find_end(wrong_mgf, hash);
            expect(!mgf_hash.empty()) << fatal;
            mgf_hash.back() = std::byte{2};
            auto unsupported = cms::decrypt(wrong_mgf, identities);
            expect(!unsupported && unsupported.error().code == errc::not_supported);
            auto wrong_cipher = encoded;
            auto aes = std::as_bytes(std::span("\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a"sv));
            auto cipher = std::ranges::search(wrong_cipher, aes);
            expect(!cipher.empty()) << fatal;
            cipher.back() = std::byte{0x02};
            expect(!cms::decrypt(wrong_cipher, identities));
            auto trailing = encoded;
            trailing.push_back(std::byte{});
            expect(!cms::decrypt(trailing, identities));
            expect(!cms::decrypt(byte_view(encoded).first(encoded.size() - 1), identities));
            // Changing the IV changes the last padding byte of this single-block message.
            encoded[encoded.size() - 19] ^= std::byte{1};
            auto invalid = cms::decrypt(encoded, identities);
            expect(!invalid && invalid.error().code == cms::errc::decryption_failed);
            auto signing = issue(key, key_usage_flags::digital_signature, false);
            checked(identities.add(signing));
            auto denied = cms::encrypt({}, identities, profile);
            expect(!denied && denied.error().code == crypto::key_errc::incompatible_key);
            identities.remove(signing).value();
            checked(identities.add(certificate_loader::load_file(ctx, "certificate.pem").value()));
            expect(!cms::encrypt({}, identities, profile));
            while (identities.size() < 65) checked(identities.add(leaf));
            auto limit = cms::encrypt({}, identities, profile);
            expect(!limit && limit.error().code == errc::limit_exceeded);
        }
    };
}
