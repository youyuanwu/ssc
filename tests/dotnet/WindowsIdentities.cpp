module ssc.tests.dotnet;
import std;
import ssc.cms;
import ssc.crypto.windows;
import ssc.native.windows;
import ssc.x509.backend;

using namespace ssc;
using namespace ssc::x509;
using namespace ssc::native::windows;
namespace store_detail = ssc::x509::detail;

static certificate_store test_store(const provider_context& ctx, const std::wstring& name)
{
    auto flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG |
        CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG;
    store_detail::store_handle handle(CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, name.c_str()));
    if (!handle) throw std::system_error(GetLastError(), std::system_category(), "CertOpenStore(test)");
    return store_detail::store_impl::wrap_store(store_detail::adopt_system_store(ctx, std::move(handle),
        store_location::current_user, open_mode::read_write));
}

static void check_provider_info(const certificate& cert, const std::wstring& container)
{
    auto native = store_detail::windows_handle(cert);
    DWORD size = 0;
    auto read = [&](void* buffer) {
        if (!CertGetCertificateContextProperty(native, CERT_KEY_PROV_INFO_PROP_ID, buffer, &size)) {
            throw std::system_error(GetLastError(), std::system_category(), "Read persisted provider info");
        }
    };
    read(nullptr);
    if (size < sizeof(CRYPT_KEY_PROV_INFO)) throw std::runtime_error("Missing provider info");
    bytes data(size);
    read(data.data());
    auto info = reinterpret_cast<const CRYPT_KEY_PROV_INFO*>(data.data());
    if (!info->pwszContainerName || info->pwszContainerName != container || !info->pwszProvName ||
        std::wstring_view(info->pwszProvName) != MS_KEY_STORAGE_PROVIDER || info->dwProvType || info->dwFlags) {
        throw std::runtime_error("Unexpected CurrentUser Software KSP association");
    }
    crypto::detail::ncrypt_handle provider, key;
    auto status = NCryptOpenStorageProvider(&provider.value, info->pwszProvName, 0);
    if (status) throw std::system_error(status, std::system_category(), "NCryptOpenStorageProvider");
    status = NCryptOpenKey(provider.value, &key.value, info->pwszContainerName, info->dwKeySpec, NCRYPT_SILENT_FLAG);
    if (status) throw std::system_error(status, std::system_category(), "NCryptOpenKey(stored key spec)");
    if (info->dwKeySpec != 0) throw std::runtime_error("Expected no legacy key spec");
}

static void check_renewal(const provider_context& ctx, const std::wstring& name, const std::wstring& container,
    const crypto::private_key& signer, crypto::signature_scheme scheme)
{
    auto issued = persisted_certificate(signer, scheme);
    auto leaf = certificate_loader::load(ctx, issued.raw_data()).value();
    auto renewed = leaf.copy_with_private_key(signer).value();
    test_store(ctx, name).import_identity(renewed).value();
    auto store = test_store(ctx, name);
    auto entries = store.certificates().value();
    if (entries.size() != 2 || !entries.contains(leaf).value()) throw std::runtime_error("Missing renewal");
    for (const auto& entry : entries) check_provider_info(entry, container);
    store.remove(leaf).value();
}

void check_windows_identities(const provider_context& ctx, std::string_view profile)
{
    if (profile != "rsa" && profile != "ec") throw std::runtime_error("Invalid identity profile");
    auto id = read_text("id");
    if (id.size() != 32 || id.find_first_not_of("0123456789abcdef") != std::string::npos) {
        throw std::runtime_error("Invalid test store ID");
    }
    auto name = L"SSC-Test-" + std::wstring(id.begin(), id.end());
    auto container = L"ssc-identity-" + std::wstring(id.begin(), id.end());
    auto scheme = profile == "rsa" ? crypto::signature_scheme::rsa_pss_sha256 : crypto::signature_scheme::ecdsa_p256_sha256;
    auto der = [&] {
        auto key = crypto::private_key::open_persisted(ctx, crypto::key_storage_location::current_user,
            "ssc-identity-" + id).value();
        auto identity = persisted_certificate(key, scheme);
        auto leaf = certificate_loader::load(ctx, identity.raw_data()).value();
        store_detail::store_handle memory(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
        if (!memory) throw std::system_error(GetLastError(), std::system_category(), "CertOpenStore(memory)");
        auto machine = store_detail::adopt_system_store(ctx, std::move(memory),
            store_location::local_machine, open_mode::read_write);
        auto wrong_scope = machine->import_identity(identity);
        if (wrong_scope || wrong_scope.error().code != errc::invalid_argument) {
            throw std::runtime_error("Expected key location mismatch");
        }
        auto store = test_store(ctx, name);
        if (!store.certificates().value().empty()) throw std::runtime_error("Expected empty test store");
        store.add(leaf).value();
        auto duplicate = store.import_identity(identity);
        if (duplicate || duplicate.error().code != store_errc::already_exists) {
            throw std::runtime_error("Expected duplicate identity rejection");
        }
        auto existing = store.certificates().value();
        if (existing.size() != 1 || existing.at(0).has_private_key() || !existing.contains(leaf).value()) {
            throw std::runtime_error("Failed import changed the public entry");
        }
        store.remove(leaf).value();
        store.import_identity(identity).value();
        return leaf.export_der();
    }();
    {
        auto installed = test_store(ctx, name).certificates().value();
        if (installed.size() != 1 || !installed.at(0).has_private_key() ||
            !std::ranges::equal(installed.at(0).raw_data(), der)) {
            throw std::runtime_error("Unexpected SSC store contents");
        }
        check_provider_info(installed.at(0), container);
        if (profile == "rsa") check_persisted_cms(ctx, installed.at(0), der);
        check_renewal(ctx, name, container, installed.at(0).get_private_key().value(), scheme);
    }
    send("certificate", der);
    auto challenge = read_bytes("challenge");
    auto signer = [&] {
        auto snapshot = test_store(ctx, name).certificates().value();
        if (snapshot.size() != 1 || !std::ranges::equal(snapshot.at(0).raw_data(), der)) {
            throw std::runtime_error("Unexpected .NET store contents");
        }
        return snapshot.at(0).get_private_key().value();
    }();
    auto denied = signer.delete_persisted();
    if (denied || denied.error().code != errc::not_supported) {
        throw std::runtime_error("Certificate signer acquired storage authority");
    }
    check_renewal(ctx, name, container, signer, scheme);
    auto leaf = certificate_loader::load(ctx, der).value();
    auto retained = leaf.copy_with_private_key(signer).value();
    test_store(ctx, name).remove(leaf).value();
    send("signature", signer.sign(scheme, challenge).value());

    if (read_text("key-deleted") != id) throw std::runtime_error("Expected test key deletion");
    auto stale = test_store(ctx, name).import_identity(retained);
    if (stale || stale.error().code != crypto::key_errc::key_not_found ||
        !test_store(ctx, name).certificates().value().empty()) {
        throw std::runtime_error("Stale key must fail before publishing the certificate");
    }
}
