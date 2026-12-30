module ssc.cms.backend;
import std;
import ssc.native.windows;
import ssc.crypto.windows;
import ssc.x509.backend;

using namespace ssc::native::windows;

namespace ssc::cms::detail {

static CRYPT_DATA_BLOB blob(byte_view data)
{
    return {static_cast<DWORD>(data.size()), reinterpret_cast<BYTE*>(const_cast<std::byte*>(data.data()))};
}

static result<bytes> encode(LPCSTR type, const void* value)
{
    return crypto::detail::encode_object(type, value, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING);
}

static result<bytes> singleton(byte_view encoded, std::byte tag)
{
    // For a singleton, SEQUENCE OF and SET OF differ only by tag.
    auto item = blob(encoded);
    CRYPT_SEQUENCE_OF_ANY sequence{1, &item};
    auto result = encode(X509_SEQUENCE_OF_ANY, &sequence);
    if (result) result->front() = tag;
    return result;
}

static result<bytes> content_info(byte_view data, signature_mode mode)
{
    auto oid = std::to_array(szOID_RSA_data);
    CRYPT_CONTENT_INFO content{oid.data(), {}};
    if (mode == signature_mode::detached) return encode(PKCS_CONTENT_INFO, &content);
    auto input = blob(data);
    auto octets = encode(X509_OCTET_STRING, &input);
    if (!octets) return std::unexpected(octets.error());
    content.Content = blob(*octets);
    return encode(PKCS_CONTENT_INFO, &content);
}

result<bytes> windows_sign(byte_view data, const x509::certificate& signer, const crypto::private_key& key,
    signature_mode mode, crypto::signature_scheme scheme)
{
    auto cert = x509::detail::windows_handle(signer);
    if (!cert) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS signer"});
    // CryptSignMessage cannot sign with an ephemeral BCrypt handle.
    auto signature = key.sign(scheme, data);
    if (!signature) return std::unexpected(signature.error());
    auto sha256 = std::to_array(szOID_NIST_sha256);
    auto pss = std::to_array(szOID_RSA_SSA_PSS);
    auto rsa = std::to_array(szOID_RSA_RSA);
    auto ec = std::to_array(szOID_ECDSA_SHA256);
    CMSG_CMS_SIGNER_INFO info{};
    info.dwVersion = CMSG_SIGNER_INFO_V1;
    info.SignerId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
    info.SignerId.IssuerSerialNumber = {cert->pCertInfo->Issuer, cert->pCertInfo->SerialNumber};
    info.HashAlgorithm.pszObjId = sha256.data();
    bytes parameters;
    if (scheme == crypto::signature_scheme::rsa_pss_sha256) {
        auto encoded = x509::detail::windows_pss_parameters();
        if (!encoded) return std::unexpected(encoded.error());
        parameters = std::move(*encoded);
        info.HashEncryptionAlgorithm = {pss.data(), blob(parameters)};
    } else {
        info.HashEncryptionAlgorithm.pszObjId = scheme == crypto::signature_scheme::rsa_pkcs1_sha256
            ? rsa.data() : ec.data();
    }
    info.EncryptedHash = blob(*signature);
    auto entry = encode(CMS_SIGNER_INFO, &info);
    if (!entry) return std::unexpected(entry.error());
    auto signers = singleton(*entry, std::byte{0x31});
    if (!signers) return std::unexpected(signers.error());
    auto hash = encode(X509_ALGORITHM_IDENTIFIER, &info.HashAlgorithm);
    if (!hash) return std::unexpected(hash.error());
    auto digests = singleton(*hash, std::byte{0x31});
    if (!digests) return std::unexpected(digests.error());
    auto certificates = singleton(signer.raw_data(), std::byte{0xa0});
    if (!certificates) return std::unexpected(certificates.error());
    auto content = content_info(data, mode);
    if (!content) return std::unexpected(content.error());
    BYTE version[]{2, 1, 1};
    CRYPT_DER_BLOB fields[]{{sizeof(version), version}, blob(*digests), blob(*content), blob(*certificates), blob(*signers)};
    auto oid = std::to_array(szOID_RSA_signedData);
    CRYPT_CONTENT_INFO_SEQUENCE_OF_ANY message{oid.data(), static_cast<DWORD>(std::size(fields)), fields};
    return encode(PKCS_CONTENT_INFO_SEQUENCE_OF_ANY, &message);
}

}
