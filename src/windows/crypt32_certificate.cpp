module ssc.x509.backend;
import std;
import ssc.native.windows;
import ssc.x509.pkcs12;
import :windows_names;
import :windows_certificate;
import :windows_extensions;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

using namespace windows;

PCCERT_CONTEXT windows_handle(const certificate& cert)
{
    if (cert.selected_provider() != provider::cng) return nullptr;
    return static_cast<const windows_certificate&>(backend::native(cert)).get();
}

static result<bytes> encode_pkcs7(std::span<const certificate> certificates)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_ENUM_ARCHIVED_FLAG, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    for (const auto& cert : certificates) {
        auto native = windows_handle(cert);
        if (!native) return std::unexpected(error{errc::provider_mismatch, "PKCS7 certificate"});
        if (!CertAddCertificateLinkToStore(store.get(), native, CERT_STORE_ADD_ALWAYS, nullptr)) {
            return win_error("CertAddCertificateLinkToStore", errc::provider_failure);
        }
    }
    CRYPT_DATA_BLOB blob{};
    auto save = [&] {
        return CertSaveStore(store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
            CERT_STORE_SAVE_AS_PKCS7, CERT_STORE_SAVE_TO_MEMORY, &blob, 0);
    };
    if (!save()) return win_error("CertSaveStore", errc::provider_failure);
    bytes output(blob.cbData);
    blob.pbData = reinterpret_cast<BYTE*>(output.data());
    if (!save()) return win_error("CertSaveStore", errc::provider_failure);
    output.resize(blob.cbData);
    return output;
}

static result<certificate_ptr> load_crypt32(provider_context ctx, certificate_limits limits,
    byte_view input, bytes*)
{
    windows_certificate::owner cert(CertCreateCertificateContext(X509_ASN_ENCODING,
        reinterpret_cast<const BYTE*>(input.data()), static_cast<DWORD>(input.size())), CertFreeCertificateContext);
    if (!cert) return win_error("CertCreateCertificateContext");
    if (auto status = check_certificate(*cert->pCertInfo); !status) return std::unexpected(status.error());
    return std::make_shared<windows_certificate>(ctx, limits, std::move(cert));
}

const backend crypt32_backend{encode_pkcs7, pkcs12::windows_verify_mac, pkcs12::windows_export, load_crypt32, decode_name,
    windows::constraints, windows::usage, windows::purposes, windows::alt_names,
    windows::subject_id, windows::authority_id, windows::valid_utf8,
    windows_subject, windows_self_sign, windows_sign_crl, windows_chain, windows_crl, windows_memory, windows_system};

}
