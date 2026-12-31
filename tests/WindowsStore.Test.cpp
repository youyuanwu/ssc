#define WIN32_LEAN_AND_MEAN
#define CMSG_ENVELOPED_ENCODE_INFO_HAS_CMS_FIELDS
#define CRYPT_DECRYPT_MESSAGE_PARA_HAS_EXTRA_FIELDS
#define NOMINMAX
#include <windows.h>
#include <ncrypt.h>
#include <wincrypt.h>

import std;
import ssc.cms;
#ifdef TEST_SCHANNEL
import ssc.tls.schannel;
#endif
import ssc.x509.backend;
import ssc.tests.identity;
import boost.ut;

using namespace ssc;
using namespace ssc::x509;
namespace x509_detail = ssc::x509::detail;

static x509_detail::store_handle memory_store()
{
    x509_detail::store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) throw std::system_error(GetLastError(), std::system_category(), "CertOpenStore");
    return store;
}

static void check_native(SECURITY_STATUS status, const char* operation)
{
    if (status) throw std::system_error(status, std::system_category(), operation);
}

struct test_handle {
    NCRYPT_HANDLE value = 0;
    ~test_handle() { if (value) NCryptFreeObject(value); }
};

enum class native_algorithm { rsa, ecdsa, ecdh };

static certificate native_identity(const provider_context& ctx, native_algorithm algorithm, bool mismatch,
    DWORD usage = NCRYPT_ALLOW_ALL_USAGES, x509_detail::store_handle* retained_store = nullptr)
{
    test_handle provider, key;
    check_native(NCryptOpenStorageProvider(&provider.value, MS_KEY_STORAGE_PROVIDER, 0), "NCryptOpenStorageProvider");
    const bool rsa = algorithm == native_algorithm::rsa;
    auto name = rsa ? NCRYPT_RSA_ALGORITHM :
        algorithm == native_algorithm::ecdh ? NCRYPT_ECDH_P256_ALGORITHM : NCRYPT_ECDSA_P256_ALGORITHM;
    // A null name creates an ephemeral key, never a user or machine container.
    check_native(NCryptCreatePersistedKey(provider.value, &key.value, name, nullptr, 0, 0), "NCryptCreatePersistedKey");
    if (algorithm == native_algorithm::ecdh || usage != NCRYPT_ALLOW_ALL_USAGES) {
        check_native(NCryptSetProperty(key.value, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage),
            sizeof(usage), 0), "NCryptSetProperty(Key Usage)");
    }
    if (rsa) {
        DWORD bits = 2048;
        check_native(NCryptSetProperty(key.value, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits),
            sizeof(bits), 0), "NCryptSetProperty");
    }
    check_native(NCryptFinalizeKey(key.value, NCRYPT_SILENT_FLAG), "NCryptFinalizeKey");
    auto leaf = certificate_loader::load_file(ctx, rsa ? "rsa.pem" : "dotnet.pem").value();
    if (!mismatch) {
        DWORD size = 0;
        auto read = [&](CERT_PUBLIC_KEY_INFO* info) {
            return CryptExportPublicKeyInfo(key.value, CERT_NCRYPT_KEY_SPEC, X509_ASN_ENCODING, info, &size);
        };
        if (!read(nullptr)) throw std::system_error(GetLastError(), std::system_category(), "CryptExportPublicKeyInfo");
        bytes info(size);
        if (!read(reinterpret_cast<CERT_PUBLIC_KEY_INFO*>(info.data()))) {
            throw std::system_error(GetLastError(), std::system_category(), "CryptExportPublicKeyInfo");
        }
        if (!CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info.data(), nullptr, &size)) {
            throw std::system_error(GetLastError(), std::system_category(), "CryptEncodeObject");
        }
        bytes spki(size);
        if (!CryptEncodeObject(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, info.data(),
            reinterpret_cast<BYTE*>(spki.data()), &size)) {
            throw std::system_error(GetLastError(), std::system_category(), "CryptEncodeObject");
        }
        leaf = with_subject_spki(ctx, leaf, spki);
    }
    auto store = memory_store();
    PCCERT_CONTEXT entry = nullptr;
    auto der = leaf.raw_data();
    if (!CertAddEncodedCertificateToStore(store.get(), X509_ASN_ENCODING,
        reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()), CERT_STORE_ADD_NEW, &entry)) {
        throw std::system_error(GetLastError(), std::system_category(), "CertAddEncodedCertificateToStore");
    }
    std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner(entry, CertFreeCertificateContext);
    CERT_KEY_CONTEXT key_context{};
    key_context.cbSize = sizeof(key_context);
    key_context.hNCryptKey = key.value;
    key_context.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
    if (!CertSetCertificateContextProperty(entry, CERT_KEY_CONTEXT_PROP_ID, 0, &key_context)) {
        throw std::system_error(GetLastError(), std::system_category(), "CertSetCertificateContextProperty");
    }
    key.value = 0;
    if (retained_store) {
        retained_store->reset(CertDuplicateStore(store.get()));
        if (!*retained_store) throw std::system_error(GetLastError(), std::system_category(), "CertDuplicateStore");
    }
    auto reader = x509_detail::adopt_system_store(ctx, std::move(store), store_location::current_user, open_mode::read_only);
    std::vector<certificate> snapshot;
    reader->copy_to(snapshot).value();
    return snapshot.at(0);
}

int main()
{
    using namespace boost::ut;

    "cms_compares_opensf_crypt32_message_calls_in_an_isolated_store"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        x509_detail::store_handle store;
        auto cert = native_identity(ctx, native_algorithm::rsa, false, NCRYPT_ALLOW_ALL_USAGES, &store);
        certificate_collection identities(ctx);
        expect(identities.add(cert).has_value()) << fatal;
        const std::wstring text = L"SSC test";
        auto data = std::as_bytes(std::span(text));
        auto encoded = cms::encrypt(data, identities, cms::encryption_profile::rsa_oaep_sha256_aes256_cbc).value();
        auto handle = store.get();
        CRYPT_DECRYPT_MESSAGE_PARA parameters{};
        parameters.cbSize = sizeof(parameters);
        parameters.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        parameters.cCertStore = 1;
        parameters.rghCertStore = &handle;
        parameters.dwFlags = CRYPT_MESSAGE_SILENT_KEYSET_FLAG;
        auto read = [&](BYTE* out, DWORD& size) {
            return CryptDecryptMessage(&parameters, reinterpret_cast<BYTE*>(encoded.data()),
                static_cast<DWORD>(encoded.size()), out, &size, nullptr);
        };
        DWORD size = 0;
        expect(read(nullptr, size) != 0) << fatal;
        secure_buffer result(size);
        expect(read(reinterpret_cast<BYTE*>(result.bytes().data()), size) != 0) << fatal;
        expect(std::ranges::equal(result.bytes().first(size), data));

        // OpenSF specifies AES-256-CBC but leaves RSA transport at the Crypt32 default.
        std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> recipient(
            CertEnumCertificatesInStore(handle, nullptr), CertFreeCertificateContext);
        expect(recipient != nullptr) << fatal;
        auto target = recipient.get();
        char algorithm[] = szOID_NIST_AES256_CBC;
        CRYPT_ENCRYPT_MESSAGE_PARA writer{};
        writer.cbSize = sizeof(writer);
        writer.dwMsgEncodingType = parameters.dwMsgAndCertEncodingType;
        writer.ContentEncryptionAlgorithm.pszObjId = algorithm;
        auto write = [&](BYTE* out, DWORD& count) {
            return CryptEncryptMessage(&writer, 1, &target, reinterpret_cast<const BYTE*>(data.data()),
                static_cast<DWORD>(data.size()), out, &count);
        };
        expect(write(nullptr, size) != 0) << fatal;
        bytes legacy(size);
        expect(write(reinterpret_cast<BYTE*>(legacy.data()), size) != 0) << fatal;
        auto rejected = cms::decrypt(byte_view(legacy).first(size), identities);
        expect(!rejected && rejected.error().code == errc::not_supported);
    };

    "cms_windows_writer_preserves_pss_parameters_in_signer_info"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto signer = native_identity(ctx, native_algorithm::rsa, false, NCRYPT_ALLOW_SIGNING_FLAG);
        auto data = std::as_bytes(std::span("SSC test"));
        auto message = cms::sign(data, signer, cms::signature_mode::attached, crypto::signature_scheme::rsa_pss_sha256).value();
        auto checked = cms::check_signature(ctx, message).value();
        expect(checked.signature_valid && checked.scheme == crypto::signature_scheme::rsa_pss_sha256);
        expect(std::ranges::equal(checked.content, data));
        std::unique_ptr<void, decltype(&CryptMsgClose)> decoded(CryptMsgOpenToDecode(
            X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, 0, 0, nullptr, nullptr), CryptMsgClose);
        expect(decoded && CryptMsgUpdate(decoded.get(), reinterpret_cast<const BYTE*>(message.data()),
            static_cast<DWORD>(message.size()), TRUE)) << fatal;
        DWORD size = 0;
        expect(CryptMsgGetParam(decoded.get(), CMSG_SIGNER_INFO_PARAM, 0, nullptr, &size) != 0) << fatal;
        bytes storage(size);
        expect(CryptMsgGetParam(decoded.get(), CMSG_SIGNER_INFO_PARAM, 0, storage.data(), &size) != 0) << fatal;
        auto& algorithm = reinterpret_cast<const CMSG_SIGNER_INFO*>(storage.data())->HashEncryptionAlgorithm;
        expect(algorithm.pszObjId != nullptr) << fatal;
        auto params = std::as_bytes(std::span(algorithm.Parameters.pbData, algorithm.Parameters.cbData));
        auto expected = x509_detail::windows_pss_parameters().value();
        expect(std::string_view(algorithm.pszObjId) == szOID_RSA_SSA_PSS);
        expect(std::ranges::equal(params, expected));
    };

    "cms_signs_with_nonexportable_ncrypt_and_compares_crypt32_signatures"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto cert = native_identity(ctx, native_algorithm::rsa, false, NCRYPT_ALLOW_SIGNING_FLAG);
        const std::wstring text = L"SSC test";
        auto data = std::as_bytes(std::span(text));
        auto key = cert.get_private_key().value();
        auto request = certificate_request::create("CN=SSC native signer", key, crypto::signature_scheme::rsa_pss_sha256).value();
        using namespace std::chrono;
        auto signer = request.create_self_signed(sys_days{year{2025}/January/1}, sys_days{year{2030}/January/1}).value();
        // Compare both directions using the RSA padding CryptSignMessage emits for SHA-256.
        auto message = cms::sign(data, signer, cms::signature_mode::attached, crypto::signature_scheme::rsa_pkcs1_sha256).value();
        expect(cms::check_signature(ctx, message).value().signature_valid);
        CRYPT_VERIFY_MESSAGE_PARA reader{};
        reader.cbSize = sizeof(reader);
        reader.dwMsgAndCertEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        bytes recovered(data.size());
        DWORD size = static_cast<DWORD>(recovered.size());
        if (!CryptVerifyMessageSignature(&reader, 0, reinterpret_cast<const BYTE*>(message.data()),
            static_cast<DWORD>(message.size()), reinterpret_cast<BYTE*>(recovered.data()), &size, nullptr)) {
            throw std::system_error(GetLastError(), std::system_category(), "CryptVerifyMessageSignature");
        }
        expect(std::ranges::equal(recovered, data));

        auto target = x509_detail::windows_handle(cert);
        CRYPT_SIGN_MESSAGE_PARA writer{};
        writer.cbSize = sizeof(writer);
        writer.dwMsgEncodingType = reader.dwMsgAndCertEncodingType;
        writer.pSigningCert = target;
        writer.cMsgCert = 1;
        writer.rgpMsgCert = &target;
        writer.dwFlags = CRYPT_MESSAGE_SILENT_KEYSET_FLAG;
        const auto* input = reinterpret_cast<const BYTE*>(data.data());
        DWORD length = static_cast<DWORD>(data.size());
        char sha1[] = szOID_RSA_SHA1RSA;
        char sha256[] = szOID_NIST_sha256;
        for (auto algorithm : {sha1, sha256}) {
            writer.HashAlgorithm.pszObjId = algorithm;
            auto write = [&](BYTE* out) { return CryptSignMessage(&writer, FALSE, 1, &input, &length, out, &size); };
            expect(write(nullptr) != 0) << fatal;
            bytes encoded(size);
            expect(write(reinterpret_cast<BYTE*>(encoded.data())) != 0) << fatal;
            auto result = cms::check_signature(ctx, byte_view(encoded).first(size));
            if (algorithm == sha1) {
                expect(!result && result.error().code == errc::not_supported);
            } else {
                expect(result && result->signature_valid && result->scheme == crypto::signature_scheme::rsa_pkcs1_sha256 &&
                    std::ranges::equal(result->content, data));
            }
        }
    };

    "cms_uses_only_decrypt_enabled_ncrypt_keys"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        for (DWORD usage : {NCRYPT_ALLOW_DECRYPT_FLAG, NCRYPT_ALLOW_SIGNING_FLAG}) {
            auto cert = native_identity(ctx, native_algorithm::rsa, false, usage);
            certificate_collection identities(ctx);
            expect(identities.add(cert).has_value()) << fatal;
            bytes data{std::byte{0x41}, std::byte{}};
            auto message = cms::encrypt(data, identities, cms::encryption_profile::rsa_oaep_sha256_aes256_cbc).value();
            auto plain = cms::decrypt(message, identities);
            if (usage == NCRYPT_ALLOW_DECRYPT_FLAG) {
                expect(plain && std::ranges::equal(plain->bytes(), data));
                expect(!cert.get_private_key());
                auto stale = native_identity(ctx, native_algorithm::rsa, false, NCRYPT_ALLOW_DECRYPT_FLAG);
                certificate_collection rotated(ctx);
                expect(rotated.add(stale).has_value()) << fatal;
                auto mismatch = cms::decrypt(message, rotated);
                expect(!mismatch) << fatal;
                expect(mismatch.error().code == cms::errc::decryption_failed)
                    << std::format("{}: {:#x}", mismatch.error().operation, mismatch.error().native_code);
                expect(rotated.add(cert).has_value()) << fatal;
                auto recovered = cms::decrypt(message, rotated);
                expect(recovered && std::ranges::equal(recovered->bytes(), data));
            } else {
                expect(!plain && plain.error().code == crypto::key_errc::incompatible_key);
                // A retained signer still has its original KSP restrictions after reattachment.
                auto public_only = certificate_loader::load(ctx, cert.raw_data()).value();
                auto signer = cert.get_private_key().value();
                identities.clear();
                expect(identities.add(public_only.copy_with_private_key(signer).value()).has_value()) << fatal;
                auto denied = cms::decrypt(message, identities);
                expect(!denied && denied.error().code == errc::provider_failure &&
                    denied.error().source == error_source::ncrypt && denied.error().native_code != 0);
            }
        }
    };

    "system_store_policy_on_an_isolated_crypt32_collection"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
        auto source = certificate_store::open_memory(ctx).value();
        source.add(cert).value();
        auto from_memory = source.certificates().value();

        // Model a logical Windows store with a private, writable physical store.
        auto physical = memory_store();
        x509_detail::store_handle logical(CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, nullptr));
        expect(logical != nullptr) << fatal;
        expect(CertAddStoreToCollection(logical.get(), physical.get(),
            CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0) != 0) << fatal;
        auto writer = x509_detail::adopt_system_store(ctx, std::move(logical), store_location::current_user, open_mode::read_write);
        auto key = crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256).value();
        auto attached = with_subject_key(ctx, cert, key).copy_with_private_key(key).value();
        auto persist = writer->add(attached);
        expect(!persist && persist.error().code == errc::not_supported);
        writer->add(from_memory.at(0)).value();
        auto duplicate = writer->add(cert);
        expect(!duplicate && duplicate.error().code == store_errc::already_exists);
        std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> stored(
            CertEnumCertificatesInStore(physical.get(), nullptr), CertFreeCertificateContext);
        expect(stored != nullptr) << fatal;
        DWORD size = 0;
        expect(!CertGetCertificateContextProperty(stored.get(), CERT_FIRST_USER_PROP_ID, nullptr, &size));
        stored.reset();

        auto reader = x509_detail::adopt_system_store(ctx, std::move(physical), store_location::current_user, open_mode::read_only);
        auto add = reader->add(cert);
        auto remove = reader->remove(cert);
        expect(!add && add.error().code == store_errc::read_only);
        expect(!remove && remove.error().code == store_errc::read_only);
        std::vector<certificate> snapshot;
        reader->copy_to(snapshot).value();
        expect(snapshot.size() == 1) << fatal;
        auto different = cert.export_der();
        different.back() ^= std::byte{1};
        auto missing = writer->remove(certificate_loader::load(ctx, different).value());
        expect(!missing && missing.error().code == store_errc::not_found);
        writer->remove(snapshot.front()).value();
        std::vector<certificate> empty;
        reader->copy_to(empty).value();
        expect(empty.empty());
        reader.reset();
        writer.reset();
        expect(std::ranges::equal(snapshot.front().raw_data(), cert.raw_data()));
    };

    "native_store_keys_are_checked_and_sign_after_the_certificate_is_released"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        for (auto algorithm : {native_algorithm::ecdsa, native_algorithm::rsa, native_algorithm::ecdh}) {
            const bool rsa = algorithm == native_algorithm::rsa;
            auto scheme = rsa ? crypto::signature_scheme::rsa_pss_sha256 : crypto::signature_scheme::ecdsa_p256_sha256;
            auto cert = native_identity(ctx, algorithm, false);
            auto leaf = certificate_loader::load(ctx, cert.raw_data()).value();
            auto acquired = [&] {
                expect(cert.has_private_key());
                auto first = cert.get_private_key();
                if (!first) {
                    auto error = first.error();
                    throw std::runtime_error(std::format("{}: {} ({:#x})", error.operation, error.code.message(), error.native_code));
                }
                auto memory = certificate_store::open_memory(ctx).value();
                memory.add(cert).value();
                auto snapshot = memory.certificates().value();
                memory.remove(cert).value();
                cert = leaf;
                return snapshot.at(0).get_private_key().value();
            }();
            expect(std::ranges::equal(acquired.public_key().value().export_subject_public_key_info(),
                leaf.public_key().value().export_subject_public_key_info()));
            auto message = std::as_bytes(std::span("native signer"));
            auto signed_data = acquired.sign(scheme, message).value();
            expect(leaf.public_key().value().verify(scheme, message, signed_data).value());
            if (rsa) {
                constexpr auto pkcs1 = crypto::signature_scheme::rsa_pkcs1_sha256;
                auto signed_pkcs1 = acquired.sign(pkcs1, message).value();
                expect(leaf.public_key().value().verify(pkcs1, message, signed_pkcs1).value());
            }
            auto request = certificate_request::create("CN=SSC native key", acquired, scheme).value();
            auto now = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
            auto issued = request.create_self_signed(now, now + std::chrono::hours(1)).value();
            auto der = issued.raw_data();
            std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> context(
                CertCreateCertificateContext(X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(der.data()),
                    static_cast<DWORD>(der.size())), CertFreeCertificateContext);
            expect(context != nullptr) << fatal;
            expect(CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CERT,
                const_cast<CERT_CONTEXT*>(context.get()), CRYPT_VERIFY_CERT_SIGN_ISSUER_CERT,
                const_cast<CERT_CONTEXT*>(context.get()), 0, nullptr) != 0);
            auto denied = acquired.export_unencrypted_pkcs8();
            expect(!denied && denied.error().code == crypto::key_errc::key_not_exportable);
            auto deletion = acquired.delete_persisted();
            expect(!deletion && deletion.error().code == errc::not_supported);
            expect(!acquired.export_encrypted_pkcs8({}, 2048));
            auto attached = leaf.copy_with_private_key(acquired).value();
            expect(attached.has_private_key());
            auto writer = x509_detail::adopt_system_store(ctx, memory_store(),
                store_location::current_user, open_mode::read_write);
            auto install = writer->import_identity(attached);
            expect(!install && install.error().code == errc::not_supported);
            auto wrong = native_identity(ctx, algorithm, true).get_private_key();
            expect(!wrong && wrong.error().code == crypto::key_errc::key_mismatch);
        }
    };

#ifdef TEST_SCHANNEL
    "tls_selection_reports_mismatched_native_keys_with_the_input_index"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto wrong = native_identity(ctx, native_algorithm::rsa, true);
        certificate_collection identities(ctx);
        (void)identities.add(wrong).value();
        tls::selection_policy policy{tls::role::server, wrong.not_before().value()};
        auto selected = tls::certificate_selector::select<tls::schannel::binding>(identities, policy).value();
        expect(selected.candidates.empty() && selected.errors.size() == 1u) << fatal;
        expect(selected.errors.front().index == 0u && selected.errors.front().reason.code == crypto::key_errc::key_mismatch);
    };
#endif

    "agreement_only_native_keys_cannot_be_acquired_for_signing"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto cert = native_identity(ctx, native_algorithm::ecdh, false, NCRYPT_ALLOW_KEY_AGREEMENT_FLAG);
        auto key = cert.get_private_key();
        expect(!key && key.error().code == crypto::key_errc::incompatible_key);
    };

    "identity_installation_requires_a_writable_store_and_named_key"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto leaf = certificate_loader::load_file(ctx, "dotnet.pem").value();
        auto signer = crypto::private_key::generate_rsa(ctx, 2048, crypto::key_export_policy::exportable).value();
        auto public_only = with_subject_key(ctx, certificate_loader::load_file(ctx, "rsa.pem").value(), signer);
        auto ephemeral = public_only.copy_with_private_key(signer).value();
        auto open = [&](open_mode mode) {
            return x509_detail::store_impl::wrap_store(x509_detail::adopt_system_store(ctx, memory_store(),
                store_location::current_user, mode));
        };
        auto denied = open(open_mode::read_only).import_identity(ephemeral);
        expect(!denied && denied.error().code == store_errc::read_only);
        auto copy_denied = open(open_mode::read_only).import_identity(ephemeral, "");
        expect(!copy_denied && copy_denied.error().code == store_errc::read_only);
        auto writer = open(open_mode::read_write);
        auto missing = writer.import_identity(leaf);
        expect(!missing && missing.error().code == crypto::key_errc::key_not_found);
        auto unsupported = writer.import_identity(ephemeral);
        expect(!unsupported && unsupported.error().code == errc::not_supported);
        for (auto name : {std::string_view{}, std::string_view("a\0b", 3), std::string_view("\xff")}) {
            auto invalid = writer.import_identity(ephemeral, name);
            expect(!invalid && invalid.error().code == errc::invalid_argument);
        }
        auto too_long = writer.import_identity(ephemeral, std::string(1025, 'a'));
        expect(!too_long && too_long.error().code == errc::limit_exceeded);
        auto over_provider_limit = writer.import_identity(ephemeral, std::string(260, 'a'));
        expect(!over_provider_limit && over_provider_limit.error().code == errc::limit_exceeded);
        expect(writer.certificates().value().empty());
    };

    "persistent_add_rejects_a_key_association_without_opening_the_key"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto cert = certificate_loader::load_file(ctx, "dotnet.pem").value();
        auto source = memory_store();
        PCCERT_CONTEXT entry = nullptr;
        auto der = cert.raw_data();
        expect(CertAddEncodedCertificateToStore(source.get(), X509_ASN_ENCODING,
            reinterpret_cast<const BYTE*>(der.data()), static_cast<DWORD>(der.size()),
            CERT_STORE_ADD_NEW, &entry) != 0) << fatal;
        std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)> owner(entry, CertFreeCertificateContext);
        wchar_t name[] = L"ssc-test-no-such-container";
        wchar_t provider_name[] = MS_KEY_STORAGE_PROVIDER;
        CRYPT_KEY_PROV_INFO info{};
        info.pwszContainerName = name;
        info.pwszProvName = provider_name;
        info.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
        expect(CertSetCertificateContextProperty(entry, CERT_KEY_PROV_INFO_PROP_ID, 0, &info) != 0) << fatal;
        auto reader = x509_detail::adopt_system_store(ctx, std::move(source), store_location::current_user, open_mode::read_only);
        std::vector<certificate> snapshot;
        reader->copy_to(snapshot).value();
        expect(snapshot.at(0).has_private_key());
        auto unavailable = snapshot.at(0).get_private_key();
        expect(!unavailable && unavailable.error().code == crypto::key_errc::key_not_found &&
            unavailable.error().source == error_source::crypt32 && unavailable.error().native_code != 0);
#ifdef TEST_SCHANNEL
        certificate_collection candidates(ctx);
        candidates.add_range(snapshot).value();
        auto selected = tls::certificate_selector::select<tls::schannel::binding>(candidates,
            {tls::role::server, cert.not_before().value()}).value();
        expect(selected.candidates.empty() && selected.errors.size() == 1u) << fatal;
        const auto& reason = selected.errors.front().reason;
        expect(reason.code == unavailable.error().code && reason.source == unavailable.error().source &&
            reason.native_code == unavailable.error().native_code);
#endif
        info.dwProvType = PROV_RSA_AES;
        info.dwKeySpec = AT_SIGNATURE;
        expect(CertSetCertificateContextProperty(entry, CERT_KEY_PROV_INFO_PROP_ID, 0, &info) != 0) << fatal;
        auto legacy = snapshot.at(0).get_private_key();
        expect(!legacy && legacy.error().code == errc::not_supported);
        auto writer = x509_detail::adopt_system_store(ctx, memory_store(), store_location::current_user, open_mode::read_write);
        auto added = writer->add(snapshot.at(0));
        expect(!added && added.error().code == errc::not_supported);
        std::vector<certificate> empty;
        writer->copy_to(empty).value();
        expect(empty.empty());
    };
}
