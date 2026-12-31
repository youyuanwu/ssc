module ssc.x509.backend;
import std;
import ssc.native.windows;
import ssc.crypto.windows;
import ssc.x509.der;
import :windows_names;
import :windows_certificate;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

using namespace windows;

struct crypt32_crl final : crl_impl {
    using owner = std::unique_ptr<const CRL_CONTEXT, decltype(&CertFreeCRLContext)>;
    crypt32_crl(provider_context ctx, owner crl, std::size_t size)
        : crl_impl(ctx), native(std::move(crl)), signature_size(size) {}

    result<bool> verify_signature(const certificate& signer) const override
    {
        auto& key = windows_handle(signer)->pCertInfo->SubjectPublicKeyInfo;
        const std::string_view algorithm = key.Algorithm.pszObjId;
        auto oid = native->pCrlInfo->SignatureAlgorithm.pszObjId;
        auto info = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, oid,
            CRYPT_SIGN_ALG_OID_GROUP_ID | CRYPT_OID_DISABLE_SEARCH_DS_FLAG);
        if (info && info->cbSize >= sizeof(*info) && info->pwszCNGExtraAlgid) {
            const std::wstring_view family = info->pwszCNGExtraAlgid;
            const bool pss_key = algorithm == szOID_RSA_SSA_PSS && std::string_view(oid) == szOID_RSA_SSA_PSS;
            if ((family == NCRYPT_RSA_ALGORITHM && algorithm != szOID_RSA_RSA && !pss_key) ||
                (family == CRYPT_OID_INFO_ECC_PARAMETERS_ALGORITHM && algorithm != szOID_ECC_PUBLIC_KEY)) {
                return std::unexpected(error{crypto::key_errc::incompatible_key, "CRL signature"});
            }
        }
        if (CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL,
            const_cast<CRL_CONTEXT*>(native.get()), CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY, &key, 0, nullptr)) {
            return true;
        }
        auto code = GetLastError();
        if (code == static_cast<DWORD>(NTE_BAD_SIGNATURE) || code == static_cast<DWORD>(STATUS_INVALID_SIGNATURE)) {
            return false;
        }
        auto signature = byte_view(encoded).last(signature_size);
        if (code == static_cast<DWORD>(STATUS_INVALID_PARAMETER) && algorithm == szOID_RSA_RSA) {
            auto outside = crypto::detail::rsa_signature_out_of_range(key, signature);
            if (!outside) return std::unexpected(outside.error());
            if (*outside) return false;
        }
        if (code == ERROR_INVALID_DATA && algorithm == szOID_ECC_PUBLIC_KEY) {
            // A valid ECDSA signature from a larger curve cannot fit this key.
            auto pair = decode_object<CERT_ECC_SIGNATURE>(X509_ECC_SIGNATURE, signature);
            auto bits = CertGetPublicKeyLength(X509_ASN_ENCODING, &key);
            if (pair && bits && std::max(pair->r.cbData, pair->s.cbData) > (bits + 7) / 8) return false;
        }
        return std::unexpected(error{errc::provider_failure, "CryptVerifyCertificateSignatureEx(CRL)",
            error_source::crypt32, code});
    }

    owner native;
    std::size_t signature_size;
};

static result<void> crl_extensions(crypt32_crl& crl, const auto& source, revoked_certificate* entry = nullptr)
{
    std::vector<extension> extensions;
    for (const auto& ext : std::span(source.rgExtension, source.cExtension)) {
        extensions.push_back({ext.pszObjId, ext.fCritical != false, copy_bytes(ext.Value.pbData, ext.Value.cbData)});
    }
    return crl.read_extensions(extensions, entry);
}

result<crl_ptr> windows_crl(provider_context ctx, byte_view input, crl_fields fields)
{
    if (fields.predates_filetime) return std::unexpected(error{errc::not_supported, "CRL date before FILETIME epoch"});
    crypt32_crl::owner native(CertCreateCRLContext(X509_ASN_ENCODING, reinterpret_cast<const BYTE*>(input.data()),
        static_cast<DWORD>(input.size())), CertFreeCRLContext);
    if (!native) return win_error("CertCreateCRLContext");
    const auto& info = *native->pCrlInfo;
    if (info.cCRLEntry != fields.entries.size()) return der::invalid("CRL entry count");
    auto issuer = decode_name(std::as_bytes(std::span(info.Issuer.pbData, info.Issuer.cbData)));
    if (!issuer) return std::unexpected(issuer.error());
    auto crl = std::make_shared<crypt32_crl>(ctx, std::move(native), fields.signature_size);
    crl->issuer = std::move(*issuer);
    crl->this_update = from_file_time(info.ThisUpdate);
    if (fields.has_next_update) {
        crl->next_update = from_file_time(info.NextUpdate);
    }
    if (auto status = crl_extensions(*crl, info); !status) return std::unexpected(status.error());
    for (DWORD i = 0; i < info.cCRLEntry; ++i) {
        const auto& item = info.rgCRLEntry[i];
        fields.entries[i].revocation_time = from_file_time(item.RevocationDate);
        if (auto status = crl_extensions(*crl, item, &fields.entries[i]); !status) return std::unexpected(status.error());
    }
    crl->entries = std::move(fields.entries);
    crl->encoded.assign(input.begin(), input.end());
    return crl;
}

}
