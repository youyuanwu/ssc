module;

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#define CMSG_ENVELOPED_ENCODE_INFO_HAS_CMS_FIELDS
#include <windows.h>
#include <wincrypt.h>

module ssc.cms.backend;
import std;
import ssc.crypto.keys;
import ssc.crypto.windows;
import ssc.x509.backend;

namespace ssc::cms::detail {

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::crypt32, GetLastError()});
}

result<secure_buffer> windows_decrypt(const envelope& message, const x509::certificate_collection& identities)
{
    // CryptMsgControl cannot use BCrypt keys or request NCRYPT_SILENT_FLAG
    // on an already cached NCrypt handle. Keep both operations explicit.
    return try_identities(message, identities, [&](const crypto::private_key& key, std::size_t index)
        -> result<secure_buffer> {
        auto impl = crypto::detail::private_key_impl::retain(key);
        auto secret = impl->unwrap_oaep_sha256(message.recipients[index].encrypted_key);
        if (!secret) return std::unexpected(secret.error());
        if (message.ciphertext.empty()) return secure_buffer{};
        return crypto::detail::cng_decrypt_aes256_cbc(secret->bytes(), message.iv, message.ciphertext);
    });
}

result<bytes> windows_encrypt(byte_view data, const x509::certificate_collection& recipients, recipient_identifier id)
{
    char sha256[] = szOID_NIST_sha256;
    char mgf1[] = szOID_RSA_MGF1;
    char oaep[] = szOID_RSAES_OAEP;
    char aes[] = szOID_NIST_AES256_CBC;
    CRYPT_RSAES_OAEP_PARAMETERS params{};
    params.HashAlgorithm.pszObjId = sha256;
    params.MaskGenAlgorithm = {mgf1, params.HashAlgorithm};
    BYTE encoded_params[128];
    DWORD length = sizeof(encoded_params);
    if (!CryptEncodeObject(X509_ASN_ENCODING, PKCS_RSAES_OAEP_PARAMETERS, &params, encoded_params, &length)) {
        return failure("CryptEncodeObject(RSA-OAEP)");
    }

    // CryptMsgOpenToEncode borrows the recipient structures and certificate fields.
    std::vector<CMSG_KEY_TRANS_RECIPIENT_ENCODE_INFO> keys(recipients.size());
    std::vector<CMSG_RECIPIENT_ENCODE_INFO> entries(recipients.size());
    std::vector<bytes> identifiers(recipients.size());
    for (std::size_t i = 0; i < recipients.size(); ++i) {
        const auto& cert = recipients.at(i);
        auto context = x509::detail::windows_handle(cert);
        if (!context) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS recipient"});
        const auto& info = *context->pCertInfo;
        auto& key = keys[i];
        key.cbSize = sizeof(key);
        key.KeyEncryptionAlgorithm = {oaep, {length, encoded_params}};
        key.RecipientPublicKey = info.SubjectPublicKeyInfo.PublicKey;
        if (id == recipient_identifier::subject_key_identifier) {
            auto ski = recipient_ski(cert);
            if (!ski) return std::unexpected(ski.error());
            identifiers[i] = std::move(*ski);
            key.RecipientId.dwIdChoice = CERT_ID_KEY_IDENTIFIER;
            key.RecipientId.KeyId = {static_cast<DWORD>(identifiers[i].size()),
                reinterpret_cast<BYTE*>(identifiers[i].data())};
        } else {
            key.RecipientId.dwIdChoice = CERT_ID_ISSUER_SERIAL_NUMBER;
            key.RecipientId.IssuerSerialNumber = {info.Issuer, info.SerialNumber};
        }
        entries[i].dwRecipientChoice = CMSG_KEY_TRANS_RECIPIENT;
        entries[i].pKeyTrans = &key;
    }
    CMSG_ENVELOPED_ENCODE_INFO info{};
    info.cbSize = sizeof(info);
    info.ContentEncryptionAlgorithm.pszObjId = aes;
    info.cRecipients = static_cast<DWORD>(entries.size());
    info.rgCmsRecipients = entries.data();
    std::unique_ptr<void, decltype(&CryptMsgClose)> message(CryptMsgOpenToEncode(
        PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_ENVELOPED, &info, nullptr, nullptr), CryptMsgClose);
    if (!message) return failure("CryptMsgOpenToEncode");
    if (!CryptMsgUpdate(message.get(), reinterpret_cast<const BYTE*>(data.data()), static_cast<DWORD>(data.size()), TRUE)) {
        return failure("CryptMsgUpdate");
    }
    DWORD size = 0;
    if (!CryptMsgGetParam(message.get(), CMSG_CONTENT_PARAM, 0, nullptr, &size)) return failure("CryptMsgGetParam");
    if (size > max_envelope) return std::unexpected(error{ssc::errc::limit_exceeded, "CMS envelope"});
    bytes encoded(size);
    if (!CryptMsgGetParam(message.get(), CMSG_CONTENT_PARAM, 0, encoded.data(), &size)) return failure("CryptMsgGetParam");
    encoded.resize(size);
    return encoded;
}

}
