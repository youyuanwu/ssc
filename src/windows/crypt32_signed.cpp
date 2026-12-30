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
    auto result = crypto::detail::encode_sequence(std::span(&item, 1));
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

static result<bytes> signature_algorithm(crypto::signature_scheme scheme)
{
    if (scheme == crypto::signature_scheme::ecdsa_p256_sha256) {
        // X509_ALGORITHM_IDENTIFIER adds NULL, but ECDSA requires absent parameters.
        auto ec = std::to_array(szOID_ECDSA_SHA256);
        LPSTR name = ec.data();
        auto oid = encode(X509_OBJECT_IDENTIFIER, &name);
        if (!oid) return std::unexpected(oid.error());
        return singleton(*oid, std::byte{0x30});
    }
    if (scheme == crypto::signature_scheme::rsa_pss_sha256) {
        auto pss = std::to_array(szOID_RSA_SSA_PSS);
        auto params = x509::detail::windows_pss_parameters();
        if (!params) return std::unexpected(params.error());
        CRYPT_ALGORITHM_IDENTIFIER algorithm{pss.data(), blob(*params)};
        return encode(X509_ALGORITHM_IDENTIFIER, &algorithm);
    }
    auto rsa = std::to_array(szOID_RSA_RSA);
    CRYPT_ALGORITHM_IDENTIFIER algorithm{rsa.data(), {}};
    return encode(X509_ALGORITHM_IDENTIFIER, &algorithm);
}

result<bytes> windows_sign(byte_view data, const x509::certificate& signer, const crypto::private_key& key,
    signature_mode mode, crypto::signature_scheme scheme)
{
    auto cert = x509::detail::windows_handle(signer);
    if (!cert) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS signer"});
    // CryptSignMessage cannot sign with an ephemeral BCrypt handle.
    auto signature = key.sign(scheme, data);
    if (!signature) return std::unexpected(signature.error());

    // Some Crypt32 versions discard RSA-PSS parameters in CMS_SIGNER_INFO.
    // Encode its fields separately so the complete AlgorithmIdentifier survives.
    BYTE version[]{2, 1, 1};
    auto serial = encode(X509_MULTI_BYTE_UINT, &cert->pCertInfo->SerialNumber);
    if (!serial) return std::unexpected(serial.error());
    CRYPT_DER_BLOB identifier[]{cert->pCertInfo->Issuer, blob(*serial)};
    auto id = crypto::detail::encode_sequence(identifier);
    if (!id) return std::unexpected(id.error());
    auto sha256 = std::to_array(szOID_NIST_sha256);
    CRYPT_ALGORITHM_IDENTIFIER digest{sha256.data(), {}};
    auto hash = encode(X509_ALGORITHM_IDENTIFIER, &digest);
    if (!hash) return std::unexpected(hash.error());
    auto algorithm = signature_algorithm(scheme);
    if (!algorithm) return std::unexpected(algorithm.error());
    auto value = blob(*signature);
    auto octets = encode(X509_OCTET_STRING, &value);
    if (!octets) return std::unexpected(octets.error());
    CRYPT_DER_BLOB signer_fields[]{{sizeof(version), version}, blob(*id), blob(*hash), blob(*algorithm), blob(*octets)};
    auto entry = crypto::detail::encode_sequence(signer_fields);
    if (!entry) return std::unexpected(entry.error());
    auto signers = singleton(*entry, std::byte{0x31});
    if (!signers) return std::unexpected(signers.error());
    auto digests = singleton(*hash, std::byte{0x31});
    if (!digests) return std::unexpected(digests.error());
    auto certificates = singleton(signer.raw_data(), std::byte{0xa0});
    if (!certificates) return std::unexpected(certificates.error());
    auto content = content_info(data, mode);
    if (!content) return std::unexpected(content.error());
    CRYPT_DER_BLOB fields[]{{sizeof(version), version}, blob(*digests), blob(*content), blob(*certificates), blob(*signers)};
    auto oid = std::to_array(szOID_RSA_signedData);
    CRYPT_CONTENT_INFO_SEQUENCE_OF_ANY message{oid.data(), static_cast<DWORD>(std::size(fields)), fields};
    return encode(PKCS_CONTENT_INFO_SEQUENCE_OF_ANY, &message);
}

}
