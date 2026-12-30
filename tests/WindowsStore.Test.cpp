#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include "../src/x509_backend.hpp"
#include "../src/windows/store.hpp"

import std;
import boost.ut;

#include "CertificateWithKey.hpp"

using namespace ssc;
using namespace ssc::x509;
namespace native = ssc::x509::detail;

static native::store_handle memory_store()
{
    native::store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) throw std::system_error(GetLastError(), std::system_category(), "CertOpenStore");
    return store;
}

int main()
{
    using namespace boost::ut;

    "system_store_policy_on_an_isolated_crypt32_collection"_test = [] {
        auto ctx = provider_context::create(provider::cng).value();
        auto cert = certificate_loader::load_file(ctx, "certificate.pem").value();
        auto source = certificate_store::open_memory(ctx).value();
        source.add(cert).value();
        auto from_memory = source.certificates().value();

        // Model a logical Windows store with a private, writable physical store.
        auto physical = memory_store();
        native::store_handle logical(CertOpenStore(CERT_STORE_PROV_COLLECTION, 0, 0, 0, nullptr));
        expect(logical != nullptr) << fatal;
        expect(CertAddStoreToCollection(logical.get(), physical.get(),
            CERT_PHYSICAL_STORE_ADD_ENABLE_FLAG, 0) != 0) << fatal;
        auto writer = native::adopt_system_store(ctx, std::move(logical), open_mode::read_write);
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

        auto reader = native::adopt_system_store(ctx, std::move(physical), open_mode::read_only);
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
        CRYPT_KEY_PROV_INFO info{};
        info.pwszContainerName = name;
        info.dwKeySpec = CERT_NCRYPT_KEY_SPEC;
        expect(CertSetCertificateContextProperty(entry, CERT_KEY_PROV_INFO_PROP_ID, 0, &info) != 0) << fatal;
        auto reader = native::adopt_system_store(ctx, std::move(source), open_mode::read_only);
        std::vector<certificate> snapshot;
        reader->copy_to(snapshot).value();
        expect(snapshot.at(0).has_private_key());
        auto unavailable = snapshot.at(0).get_private_key();
        expect(!unavailable && unavailable.error().code == errc::not_supported);
        auto writer = native::adopt_system_store(ctx, memory_store(), open_mode::read_write);
        auto added = writer->add(snapshot.at(0));
        expect(!added && added.error().code == errc::not_supported);
        std::vector<certificate> empty;
        writer->copy_to(empty).value();
        expect(empty.empty());
    };
}
