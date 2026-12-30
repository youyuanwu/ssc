module;

#include <openssl/cms.h>
#include <openssl/cmserr.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <openssl/rsa.h>
#include <openssl/rsaerr.h>

module ssc.cms.backend;
import std;
import ssc.crypto.openssl;
import ssc.x509.backend;

namespace ssc::cms::detail {

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{ssc::errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

static bool rejected_data(unsigned long code)
{
    const int reason = ERR_GET_REASON(code);
    switch (ERR_GET_LIB(code)) {
    case ERR_LIB_RSA:
        return reason == RSA_R_OAEP_DECODING_ERROR || reason == RSA_R_PADDING_CHECK_FAILED ||
            reason == RSA_R_DATA_TOO_LARGE_FOR_MODULUS;
    case ERR_LIB_PROV:
        return reason == PROV_R_BAD_DECRYPT || reason == PROV_R_FAILED_TO_DECRYPT;
    case ERR_LIB_EVP:
        return reason == EVP_R_BAD_DECRYPT;
    default: return false;
    }
}

static result<void> decrypt_key(CMS_ContentInfo* cms, CMS_RecipientInfo* recipient, const crypto::private_key& key)
{
    auto native = crypto::detail::openssl_handle(key);
    if (!native) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS recipient key"});
    if (!EVP_PKEY_up_ref(native)) return failure("EVP_PKEY_up_ref");
    if (!CMS_RecipientInfo_set0_pkey(recipient, native)) {
        EVP_PKEY_free(native);
        return failure("CMS_RecipientInfo_set0_pkey");
    }
    const bool marked = ERR_set_mark() == 1;
    const int status = CMS_RecipientInfo_decrypt(cms, recipient);
    // With an existing caller mark we can only inspect the final error.
    // OpenSSL 3 and 4 append different wrappers for rejected encrypted keys.
    auto code = marked ? ERR_peek_last_error() : ERR_peek_error();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    if (status == 1) return {};
    if (rejected_data(code) || (marked &&
        ((ERR_GET_LIB(code) == ERR_LIB_CMS && ERR_GET_REASON(code) == CMS_R_CMS_LIB) ||
         (ERR_GET_LIB(code) == ERR_LIB_EVP && ERR_GET_REASON(code) == ERR_R_EVP_LIB)))) {
        return std::unexpected(error{crypto::key_errc::key_decryption_failed, "CMS decryption"});
    }
    return std::unexpected(error{ssc::errc::provider_failure, "CMS_RecipientInfo_decrypt", error_source::openssl, code});
}

static result<secure_buffer> decrypt_content(CMS_ContentInfo* cms, std::size_t size)
{
    // Windows EnvelopedCms can encode a present empty field. Only accept it
    // after OpenSSL has successfully decrypted the selected recipient key.
    if (!size) return secure_buffer{};
    std::unique_ptr<BIO, decltype(&BIO_free_all)> stream(CMS_dataInit(cms, nullptr), BIO_free_all);
    if (!stream) return failure("CMS_dataInit");
    secure_buffer plain(size);
    std::size_t total = 0;
    const bool marked = ERR_set_mark() == 1;
    while (total < size) {
        std::size_t read = 0;
        if (!BIO_read_ex(stream.get(), plain.bytes().data() + total, size - total, &read) || !read) break;
        total += read;
    }
    const bool valid = BIO_get_cipher_status(stream.get()) == 1 && BIO_eof(stream.get()) && total < size;
    auto code = ERR_peek_last_error();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    if (!valid) {
        if (code && !rejected_data(code)) {
            return std::unexpected(error{ssc::errc::provider_failure, "CMS content", error_source::openssl, code});
        }
        return std::unexpected(error{errc::decryption_failed, "CMS decryption"});
    }
    plain.resize(total);
    return plain;
}

result<secure_buffer> openssl_decrypt(byte_view encoded, const envelope& message,
    const x509::certificate_collection& identities)
{
    auto cursor = reinterpret_cast<const unsigned char*>(encoded.data());
    auto end = cursor + encoded.size();
    std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> cms(
        d2i_CMS_ContentInfo(nullptr, &cursor, static_cast<long>(encoded.size())), CMS_ContentInfo_free);
    if (!cms || cursor != end) return std::unexpected(error{errc::invalid_envelope, "d2i_CMS_ContentInfo"});
    auto recipients = CMS_get0_RecipientInfos(cms.get());
    if (sk_CMS_RecipientInfo_num(recipients) != static_cast<int>(message.recipients.size())) {
        return std::unexpected(error{errc::invalid_envelope, "CMS recipient count"});
    }
    // Initialize CMS decryption without letting OpenSSL select or try other keys.
    if (!CMS_decrypt(cms.get(), nullptr, nullptr, nullptr, nullptr, CMS_BINARY)) return failure("CMS_decrypt");
    return try_identities(message, identities, [&](const crypto::private_key& key, std::size_t index)
        -> result<secure_buffer> {
        auto recipient = sk_CMS_RecipientInfo_value(recipients, static_cast<int>(index));
        auto status = decrypt_key(cms.get(), recipient, key);
        if (!status) return std::unexpected(status.error());
        return decrypt_content(cms.get(), message.ciphertext.size());
    });
}

static result<bytes> finish(CMS_ContentInfo* message, byte_view data, unsigned flags)
{
    const void* input = data.empty() ? static_cast<const void*>("") : data.data();
    std::unique_ptr<BIO, decltype(&BIO_free)> source(BIO_new_mem_buf(input, static_cast<int>(data.size())), BIO_free);
    if (!source || CMS_final(message, source.get(), nullptr, flags) != 1) return failure("CMS_final");
    int size = i2d_CMS_ContentInfo(message, nullptr);
    if (size <= 0) return failure("i2d_CMS_ContentInfo");
    if (static_cast<std::size_t>(size) > max_envelope) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS message"});
    }
    bytes encoded(size);
    auto out = reinterpret_cast<unsigned char*>(encoded.data());
    if (i2d_CMS_ContentInfo(message, &out) != size) return failure("i2d_CMS_ContentInfo");
    return encoded;
}

result<bytes> openssl_sign(byte_view data, const x509::certificate& signer, const crypto::private_key& key,
    signature_mode mode, crypto::signature_scheme scheme)
{
    auto cert = x509::detail::openssl_handle(signer);
    auto native = crypto::detail::openssl_handle(key);
    if (!cert || !native) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS signer"});
    const auto flags = CMS_BINARY | (mode == signature_mode::detached ? CMS_DETACHED : 0);
    std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> message(
        CMS_sign(nullptr, nullptr, nullptr, nullptr, flags | CMS_PARTIAL), CMS_ContentInfo_free);
    if (!message) return failure("CMS_sign");
    auto info = CMS_add1_signer(message.get(), cert, native, EVP_sha256(), CMS_NOATTR | CMS_KEY_PARAM);
    if (!info) return failure("CMS_add1_signer");
    auto op = CMS_SignerInfo_get0_pkey_ctx(info);
    if (!op) return failure("CMS_SignerInfo_get0_pkey_ctx");
    if (auto status = crypto::detail::configure_padding(op, scheme); !status) return std::unexpected(status.error());
    return finish(message.get(), data, flags);
}

result<bytes> openssl_encrypt(byte_view data, const x509::certificate_collection& recipients, recipient_identifier id)
{
    std::unique_ptr<CMS_ContentInfo, decltype(&CMS_ContentInfo_free)> message(
        CMS_encrypt(nullptr, nullptr, EVP_aes_256_cbc(), CMS_PARTIAL | CMS_BINARY), CMS_ContentInfo_free);
    if (!message) return failure("CMS_encrypt");
    const auto flags = CMS_KEY_PARAM | (id == recipient_identifier::subject_key_identifier ? CMS_USE_KEYID : 0);
    for (const auto& cert : recipients) {
        if (id == recipient_identifier::subject_key_identifier) {
            if (auto ski = recipient_ski(cert); !ski) return std::unexpected(ski.error());
        }
        auto native = x509::detail::openssl_handle(cert);
        if (!native) return std::unexpected(error{ssc::errc::provider_mismatch, "CMS recipient"});
        auto recipient = CMS_add1_recipient_cert(message.get(), native, flags);
        if (!recipient) return failure("CMS_add1_recipient_cert");
        auto key = CMS_RecipientInfo_get0_pkey_ctx(recipient);
        if (!key || EVP_PKEY_CTX_set_rsa_padding(key, RSA_PKCS1_OAEP_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_oaep_md(key, EVP_sha256()) <= 0 ||
            EVP_PKEY_CTX_set_rsa_mgf1_md(key, EVP_sha256()) <= 0) return failure("CMS RSA-OAEP parameters");
    }
    return finish(message.get(), data, CMS_BINARY);
}

}
