module;

#include <openssl/cms.h>
#include <openssl/cmserr.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/evperr.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>
#include <openssl/pkcs12.h>
#include <openssl/proverr.h>
#include <openssl/rsa.h>
#include <openssl/rsaerr.h>
#include <openssl/x509v3.h>
#ifdef SSC_ENABLE_TLS_OPENSSL
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#endif

export module ssc.native.openssl:headers;

export namespace ssc::native::openssl {

using ::ERR_clear_error, ::ERR_peek_error, ::ERR_peek_last_error, ::ERR_pop_to_mark, ::ERR_set_mark;
using ::OPENSSL_gmtime;

#ifdef SSC_ENABLE_TLS_OPENSSL
using ::SSL_CTX, ::SSL_CTX_new, ::SSL_CTX_free, ::SSL_CTX_use_cert_and_key, ::SSL_CTX_check_private_key;
using ::SSL_CTX_get_cert_store, ::SSL_CTX_set_verify, ::TLS_client_method, ::TLS_server_method, ::X509_check_purpose;
using ::SSL_CTX_ctrl, ::SSL_CTX_set_cert_verify_callback, ::SSL_CTX_set_purpose, ::SSL_CTX_set_ex_data;
using ::SSL_CTX_get_ex_data, ::SSL_CTX_set1_cert_store, ::SSL_CTX_set_info_callback, ::SSL_get_SSL_CTX;
using ::SSL_CTX_set_options, ::SSL_CTX_set_num_tickets, ::SSL_CTX_set_max_early_data;
using ::SSL, ::SSL_new, ::SSL_free, ::SSL_set_connect_state, ::SSL_set_accept_state, ::SSL_is_init_finished;
using ::SSL_session_reused, ::SSL_get_verify_result, ::SSL_get0_peer_certificate, ::X509_chain_up_ref;
using ::X509_check_host, ::X509_check_ip, ::X509_STORE_CTX_get0_cert, ::X509_get_ext_d2i;
using ::CRYPTO_EX_DATA, ::X509_get_extended_key_usage, ::X509_dup, ::X509_delete_ext, ::X509_get_ext_by_NID;
using ::X509_STORE_CTX_get0_untrusted, ::X509_STORE_CTX_set0_untrusted, ::X509_STORE_CTX_set_error;
using ::X509_STORE_CTX_set_error_depth, ::X509_STORE_CTX_set_current_cert;
using ::X509_STORE_CTX_get_verify_cb, ::X509_STORE_CTX_set_verify_cb;
using ::X509_STORE_CTX_get_ex_data, ::SSL_get_ex_data_X509_STORE_CTX_idx;
inline long (SSL_CTX_set_session_cache_mode)(SSL_CTX* ctx, long mode) { return SSL_CTX_set_session_cache_mode(ctx, mode); }
inline long (SSL_CTX_get_session_cache_mode)(SSL_CTX* ctx) { return SSL_CTX_get_session_cache_mode(ctx); }
int (SSL_CTX_get_ex_new_index)(long arg, void* data, CRYPTO_EX_new* create, CRYPTO_EX_dup* copy, CRYPTO_EX_free* free)
{
    return SSL_CTX_get_ex_new_index(arg, data, create, copy, free);
}
#endif

using ::BIO, ::BIO_free, ::BIO_free_all, ::BIO_new_mem_buf, ::BIO_read_ex;
using ::EVP_ENCODE_CTX, ::EVP_ENCODE_CTX_free, ::EVP_ENCODE_CTX_new;
using ::EVP_DecodeFinal, ::EVP_DecodeInit, ::EVP_DecodeUpdate, ::EVP_EncodeFinal, ::EVP_EncodeInit, ::EVP_EncodeUpdate;
using ::EVP_CIPHER_CTX, ::EVP_CIPHER_CTX_free, ::EVP_CIPHER_CTX_new;
using ::EVP_DecryptFinal_ex, ::EVP_DecryptInit_ex, ::EVP_DecryptUpdate, ::EVP_aes_256_cbc;
using ::EVP_DigestFinal_ex, ::EVP_DigestInit_ex2, ::EVP_DigestSignInit, ::EVP_DigestUpdate;
using ::EVP_MD, ::EVP_MD_CTX, ::EVP_MD_CTX_free, ::EVP_MD_CTX_new, ::EVP_MD_get0_name, ::EVP_MD_get_size;
using ::EVP_Q_digest, ::EVP_Q_mac, ::EVP_sha256, ::EVP_sha384, ::EVP_sha512;

using ::EVP_PKEY, ::EVP_PKEY_CTX, ::EVP_PKEY_CTX_free, ::EVP_PKEY_CTX_new_from_pkey;
using ::EVP_PKEY_CTX_set_rsa_mgf1_md, ::EVP_PKEY_CTX_set_rsa_oaep_md, ::EVP_PKEY_CTX_set_rsa_padding;
using ::EVP_PKEY_CTX_set_rsa_pss_saltlen, ::EVP_PKEY_CTX_set_signature_md, ::EVP_PKEY_Q_keygen;
using ::EVP_PKEY_eq, ::EVP_PKEY_free, ::EVP_PKEY_get_base_id, ::EVP_PKEY_get_bits, ::EVP_PKEY_get_group_name;
using ::EVP_PKEY_pairwise_check, ::EVP_PKEY_sign, ::EVP_PKEY_sign_init, ::EVP_PKEY_up_ref;
using ::EVP_PKEY_verify, ::EVP_PKEY_verify_init, ::EVP_PKCS82PKEY, ::EVP_PKEY2PKCS8;
using ::PKCS5_PBKDF2_HMAC, ::PKCS5_pbe2_set_iv, ::PKCS8_PRIV_KEY_INFO, ::PKCS8_PRIV_KEY_INFO_free, ::PKCS8_set0_pbe;
using ::d2i_PrivateKey, ::d2i_PKCS8_PRIV_KEY_INFO, ::i2d_PKCS8_PRIV_KEY_INFO, ::d2i_PUBKEY, ::i2d_PUBKEY;

using ::ASN1_BIT_STRING, ::ASN1_BIT_STRING_free, ::ASN1_BIT_STRING_new, ::ASN1_BIT_STRING_set_bit;
using ::ASN1_INTEGER_get_uint64, ::ASN1_INTEGER_new, ::ASN1_INTEGER_set_uint64, ::ASN1_OBJECT, ::ASN1_OBJECT_free;
using ::ASN1_INTEGER_free, ::d2i_ASN1_INTEGER, ::ASN1_put_object, ::ASN1_object_size;
using ::ASN1_ENUMERATED, ::ASN1_ENUMERATED_new, ::ASN1_ENUMERATED_set, ::ASN1_ENUMERATED_free;
using ::ASN1_OCTET_STRING, ::ASN1_OCTET_STRING_free, ::ASN1_OCTET_STRING_new, ::ASN1_OCTET_STRING_set;
using ::ASN1_STRING, ::ASN1_STRING_get0_data, ::ASN1_STRING_length, ::ASN1_STRING_set;
using ::ASN1_STRING_to_UTF8, ::ASN1_STRING_type, ::ASN1_STRING_type_new;
using ::ASN1_TIME, ::ASN1_TIME_adj, ::ASN1_TIME_check, ::ASN1_TIME_to_tm, ::ASN1_TIME_new, ::ASN1_TIME_free;
using ::OBJ_obj2txt, ::OBJ_txt2nid, ::OBJ_txt2obj, ::d2i_ASN1_BIT_STRING, ::d2i_ASN1_OBJECT, ::d2i_ASN1_OCTET_STRING;

using ::X509, ::X509_free, ::X509_new, ::X509_up_ref, ::X509_add1_ext_i2d, ::X509_get_ext, ::X509_get_ext_by_OBJ, ::X509_get_ext_count;
using ::X509_get0_notAfter, ::X509_get0_notBefore, ::X509_get0_pubkey, ::X509_get0_serialNumber;
using ::X509_get0_tbs_sigalg, ::X509_get0_uids, ::X509_get_X509_PUBKEY, ::X509_get_issuer_name;
using ::X509_get_serialNumber, ::X509_get_subject_name, ::X509_get_version, ::X509_getm_notAfter, ::X509_getm_notBefore;
using ::X509_set_issuer_name, ::X509_set_pubkey, ::X509_set_subject_name, ::X509_set_version, ::X509_sign_ctx;
using ::X509_STORE, ::X509_STORE_new, ::X509_STORE_free, ::X509_STORE_add_cert, ::X509_verify_cert;
using ::X509_get_default_cert_file, ::X509_get_default_cert_dir, ::X509_get_default_cert_file_env, ::X509_get_default_cert_dir_env;
using ::PEM_read_bio_X509, ::X509_cmp, ::X509_digest;
using ::X509_STORE_CTX, ::X509_STORE_CTX_new, ::X509_STORE_CTX_free, ::X509_STORE_CTX_init, ::X509_STORE_CTX_set_time;
using ::X509_STORE_CTX_get_error, ::X509_STORE_CTX_get_error_depth, ::X509_STORE_CTX_get0_chain;
using ::X509_ALGOR, ::X509_ALGOR_free, ::X509_ALGOR_get0, ::X509_PUBKEY_get0_param, ::X509_SIG, ::X509_SIG_free;
using ::X509_EXTENSION_get_critical, ::X509_EXTENSION_get_data, ::X509_EXTENSION_get_object;
using ::X509_CRL, ::d2i_X509_CRL, ::X509_CRL_free, ::X509_CRL_verify, ::X509_CRL_get_issuer;
using ::X509_CRL_new, ::X509_CRL_set_version, ::X509_CRL_set_issuer_name, ::X509_CRL_sign_ctx, ::i2d_X509_CRL;
using ::X509_CRL_set1_lastUpdate, ::X509_CRL_set1_nextUpdate, ::X509_CRL_add0_revoked;
using ::X509_CRL_add1_ext_i2d, ::X509_CRL_add_ext, ::X509_EXTENSION, ::X509_EXTENSION_free;
using ::X509V3_CTX, ::X509V3_set_ctx, ::X509V3_EXT_nconf_nid;
using ::X509_REVOKED_new, ::X509_REVOKED_free, ::X509_REVOKED_add1_ext_i2d;
using ::X509_REVOKED_set_serialNumber, ::X509_REVOKED_set_revocationDate;
using ::X509_CRL_get_signature_nid, ::OBJ_find_sigid_algs;
using ::X509_CRL_get0_lastUpdate, ::X509_CRL_get0_nextUpdate, ::X509_CRL_get_REVOKED;
using ::X509_CRL_get_ext_count, ::X509_CRL_get_ext, ::X509_REVOKED, ::X509_REVOKED_get0_revocationDate;
using ::X509_REVOKED_get_ext_count, ::X509_REVOKED_get_ext;
using ::X509_NAME, ::X509_NAME_ENTRY_get_data, ::X509_NAME_ENTRY_get_object, ::X509_NAME_ENTRY_set;
using ::X509_NAME_add_entry_by_txt, ::X509_NAME_cmp, ::X509_NAME_entry_count, ::X509_NAME_free, ::X509_NAME_get0_der;
using ::X509_NAME_get_entry, ::X509_NAME_get_index_by_NID, ::X509_NAME_new;
using ::d2i_X509, ::d2i_X509_NAME, ::i2d_X509, ::i2d_X509_NAME, ::i2d_X509_SIG;
using ::AUTHORITY_KEYID_free, ::BASIC_CONSTRAINTS, ::BASIC_CONSTRAINTS_free, ::BASIC_CONSTRAINTS_new;
using ::ACCESS_DESCRIPTION, ::ACCESS_DESCRIPTION_free, ::ACCESS_DESCRIPTION_new;
using ::AUTHORITY_INFO_ACCESS, ::AUTHORITY_INFO_ACCESS_free, ::AUTHORITY_INFO_ACCESS_new;
using ::CRL_DIST_POINTS, ::CRL_DIST_POINTS_free, ::CRL_DIST_POINTS_new;
using ::DIST_POINT, ::DIST_POINT_free, ::DIST_POINT_new, ::DIST_POINT_NAME_new;
using ::EXTENDED_KEY_USAGE, ::EXTENDED_KEY_USAGE_free, ::EXTENDED_KEY_USAGE_new;
using ::GENERAL_NAME, ::GENERAL_NAME_free, ::GENERAL_NAME_new, ::GENERAL_NAME_set0_value;
using ::GENERAL_NAMES, ::GENERAL_NAMES_free, ::GENERAL_NAMES_new, ::i2d_GENERAL_NAME;
using ::d2i_AUTHORITY_KEYID, ::d2i_BASIC_CONSTRAINTS, ::d2i_EXTENDED_KEY_USAGE, ::d2i_GENERAL_NAMES;

using ::PKCS7, ::PKCS7_add_certificate, ::PKCS7_free, ::PKCS7_sign, ::i2d_PKCS7;
using ::PKCS12, ::PKCS12_create, ::PKCS12_free, ::PKCS12_verify_mac, ::d2i_PKCS12, ::i2d_PKCS12, ::UTF8_getc;
using X509_stack = STACK_OF(X509);
using ::CMS_ContentInfo, ::CMS_ContentInfo_free, ::CMS_RecipientInfo, ::CMS_RecipientInfo_decrypt;
using ::CMS_RecipientInfo_get0_pkey_ctx, ::CMS_RecipientInfo_set0_pkey, ::CMS_SignerInfo_get0_pkey_ctx;
using ::CMS_add1_recipient_cert, ::CMS_add1_signer, ::CMS_dataInit, ::CMS_decrypt, ::CMS_encrypt, ::CMS_final;
using ::CMS_get0_RecipientInfos, ::CMS_sign, ::d2i_CMS_ContentInfo, ::i2d_CMS_ContentInfo;

int ERR_GET_LIB(unsigned long code) { return ::ERR_GET_LIB(code); }
int ERR_GET_REASON(unsigned long code) { return ::ERR_GET_REASON(code); }

// Parentheses suppress function-like macros in declarations, not in the calls.
X509_stack* (sk_X509_new_null)() { return sk_X509_new_null(); }
int (sk_X509_num)(const X509_stack* certs) { return sk_X509_num(certs); }
X509* (sk_X509_value)(const X509_stack* certs, int i) { return sk_X509_value(certs, i); }
int (sk_X509_push)(X509_stack* certs, X509* cert) { return sk_X509_push(certs, cert); }
void (sk_X509_free)(X509_stack* certs) { sk_X509_free(certs); }
X509_stack* (sk_X509_dup)(const X509_stack* certs) { return sk_X509_dup(certs); }
void (sk_X509_pop_free)(X509_stack* certs, void (*release)(X509*)) { sk_X509_pop_free(certs, release); }
void (OPENSSL_free)(void* data) { OPENSSL_free(data); }
long (BIO_get_cipher_status)(BIO* bio) { return BIO_get_cipher_status(bio); }
#ifdef BIO_eof
int (BIO_eof)(BIO* bio) { return BIO_eof(bio); }
#else
using ::BIO_eof;
#endif

int (sk_GENERAL_NAME_num)(const GENERAL_NAMES* names) { return sk_GENERAL_NAME_num(names); }
int (sk_X509_REVOKED_num)(const STACK_OF(X509_REVOKED)* entries) { return sk_X509_REVOKED_num(entries); }
const X509_REVOKED* (sk_X509_REVOKED_value)(const STACK_OF(X509_REVOKED)* entries, int i)
{
    return sk_X509_REVOKED_value(entries, i);
}
int (sk_ASN1_OBJECT_num)(const EXTENDED_KEY_USAGE* ids) { return sk_ASN1_OBJECT_num(ids); }
int (sk_CMS_RecipientInfo_num)(const STACK_OF(CMS_RecipientInfo)* entries) { return sk_CMS_RecipientInfo_num(entries); }
GENERAL_NAME* (sk_GENERAL_NAME_value)(const GENERAL_NAMES* names, int i) { return sk_GENERAL_NAME_value(names, i); }
ASN1_OBJECT* (sk_ASN1_OBJECT_value)(const EXTENDED_KEY_USAGE* ids, int i) { return sk_ASN1_OBJECT_value(ids, i); }
CMS_RecipientInfo* (sk_CMS_RecipientInfo_value)(const STACK_OF(CMS_RecipientInfo)* entries, int i)
{
    return sk_CMS_RecipientInfo_value(entries, i);
}
int (sk_GENERAL_NAME_push)(GENERAL_NAMES* names, GENERAL_NAME* name) { return sk_GENERAL_NAME_push(names, name); }
int (sk_ACCESS_DESCRIPTION_push)(AUTHORITY_INFO_ACCESS* items, ACCESS_DESCRIPTION* item)
{
    return sk_ACCESS_DESCRIPTION_push(items, item);
}
int (sk_DIST_POINT_push)(CRL_DIST_POINTS* points, DIST_POINT* point) { return sk_DIST_POINT_push(points, point); }
int (sk_ASN1_OBJECT_push)(EXTENDED_KEY_USAGE* ids, ASN1_OBJECT* id) { return sk_ASN1_OBJECT_push(ids, id); }

}

// Capture object-like macros for the macro-free primary interface.
namespace ssc::native::openssl::values {

#ifdef SSC_ENABLE_TLS_OPENSSL
inline constexpr auto ssl_verify_peer = SSL_VERIFY_PEER;
inline constexpr auto ssl_verify_fail_if_no_peer_cert = SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
inline constexpr auto ssl_op_no_ticket = SSL_OP_NO_TICKET;
inline constexpr auto ssl_op_no_renegotiation = SSL_OP_NO_RENEGOTIATION;
inline constexpr auto ssl_sess_cache_off = SSL_SESS_CACHE_OFF;
inline constexpr auto ssl_cb_write_alert = SSL_CB_WRITE_ALERT;
inline constexpr auto err_lib_ssl = ERR_LIB_SSL;
inline constexpr auto ssl_r_peer_did_not_return_a_certificate = SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE;
inline constexpr auto x509_check_flag_no_partial_wildcards = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
inline constexpr auto x509_check_flag_always_check_subject = X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT;
inline constexpr auto x509_check_flag_never_check_subject = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
inline constexpr auto x509_v_err_hostname_mismatch = X509_V_ERR_HOSTNAME_MISMATCH;
inline constexpr auto x509_v_err_ip_address_mismatch = X509_V_ERR_IP_ADDRESS_MISMATCH;
inline constexpr auto x509_v_err_application_verification = X509_V_ERR_APPLICATION_VERIFICATION;
inline constexpr auto ssl_ctrl_mode = SSL_CTRL_MODE;
inline constexpr auto ssl_mode_no_auto_chain = SSL_MODE_NO_AUTO_CHAIN;
inline constexpr auto x509_purpose_ssl_client = X509_PURPOSE_SSL_CLIENT;
inline constexpr auto x509_purpose_ssl_server = X509_PURPOSE_SSL_SERVER;
inline constexpr auto x509_purpose_any = X509_PURPOSE_ANY;
inline constexpr auto xku_anyeku = XKU_ANYEKU;
#endif

inline constexpr auto err_lib_cms = ERR_LIB_CMS;
inline constexpr auto err_lib_evp = ERR_LIB_EVP;
inline constexpr auto err_lib_prov = ERR_LIB_PROV;
inline constexpr auto err_lib_rsa = ERR_LIB_RSA;
inline constexpr auto err_r_evp_lib = ERR_R_EVP_LIB;
inline constexpr auto cms_r_cms_lib = CMS_R_CMS_LIB;
inline constexpr auto evp_r_bad_decrypt = EVP_R_BAD_DECRYPT;
inline constexpr auto prov_r_bad_decrypt = PROV_R_BAD_DECRYPT;
inline constexpr auto prov_r_failed_to_decrypt = PROV_R_FAILED_TO_DECRYPT;
inline constexpr auto rsa_r_data_too_large_for_modulus = RSA_R_DATA_TOO_LARGE_FOR_MODULUS;
inline constexpr auto rsa_r_oaep_decoding_error = RSA_R_OAEP_DECODING_ERROR;
inline constexpr auto rsa_r_padding_check_failed = RSA_R_PADDING_CHECK_FAILED;

inline constexpr auto evp_max_md_size = EVP_MAX_MD_SIZE;

inline constexpr auto evp_pkey_ec = EVP_PKEY_EC;
inline constexpr auto evp_pkey_rsa = EVP_PKEY_RSA;
inline constexpr auto evp_pkey_rsa_pss = EVP_PKEY_RSA_PSS;
inline constexpr auto rsa_pkcs1_oaep_padding = RSA_PKCS1_OAEP_PADDING;
inline constexpr auto rsa_pkcs1_padding = RSA_PKCS1_PADDING;
inline constexpr auto rsa_pkcs1_pss_padding = RSA_PKCS1_PSS_PADDING;
inline constexpr auto rsa_pss_saltlen_digest = RSA_PSS_SALTLEN_DIGEST;

inline constexpr auto mbstring_utf8 = MBSTRING_UTF8;
inline constexpr auto v_asn1_bmpstring = V_ASN1_BMPSTRING;
inline constexpr auto v_asn1_ia5string = V_ASN1_IA5STRING;
inline constexpr auto v_asn1_neg_integer = V_ASN1_NEG_INTEGER;
inline constexpr auto v_asn1_integer = V_ASN1_INTEGER;
inline constexpr auto v_asn1_numericstring = V_ASN1_NUMERICSTRING;
inline constexpr auto v_asn1_octet_string = V_ASN1_OCTET_STRING;
inline constexpr auto v_asn1_printablestring = V_ASN1_PRINTABLESTRING;
inline constexpr auto v_asn1_t61string = V_ASN1_T61STRING;
inline constexpr auto v_asn1_universalstring = V_ASN1_UNIVERSALSTRING;
inline constexpr auto v_asn1_utf8string = V_ASN1_UTF8STRING;
inline constexpr auto v_asn1_visiblestring = V_ASN1_VISIBLESTRING;
inline constexpr auto nid_undef = NID_undef;
inline constexpr auto nid_common_name = NID_commonName;
inline constexpr auto nid_aes_256_cbc = NID_aes_256_cbc;
inline constexpr auto nid_p256 = NID_X9_62_prime256v1;
inline constexpr auto nid_basic_constraints = NID_basic_constraints;
inline constexpr auto nid_ext_key_usage = NID_ext_key_usage;
inline constexpr auto nid_info_access = NID_info_access;
inline constexpr auto nid_crl_distribution_points = NID_crl_distribution_points;
inline constexpr auto nid_hmac_sha256 = NID_hmacWithSHA256;
inline constexpr auto nid_key_usage = NID_key_usage;
inline constexpr auto nid_crl_reason = NID_crl_reason;
inline constexpr auto nid_crl_number = NID_crl_number;
inline constexpr auto nid_authority_key_identifier = NID_authority_key_identifier;
inline constexpr auto nid_subject_alt_name = NID_subject_alt_name;
inline constexpr auto nid_subject_key_identifier = NID_subject_key_identifier;

inline constexpr auto gen_dirname = GEN_DIRNAME;
inline constexpr auto gen_dns = GEN_DNS;
inline constexpr auto gen_email = GEN_EMAIL;
inline constexpr auto gen_ipadd = GEN_IPADD;
inline constexpr auto gen_uri = GEN_URI;
inline constexpr auto x509v3_add_default = X509V3_ADD_DEFAULT;
inline constexpr auto x509_v_ok = X509_V_OK;
inline constexpr auto x509_v_err_cert_revoked = X509_V_ERR_CERT_REVOKED;
inline constexpr auto x509_v_err_cert_rejected = X509_V_ERR_CERT_REJECTED;
inline constexpr auto x509_v_err_ca_md_too_weak = X509_V_ERR_CA_MD_TOO_WEAK;
inline constexpr auto err_r_malloc_failure = ERR_R_MALLOC_FAILURE;
inline constexpr auto x509_v_err_unspecified = X509_V_ERR_UNSPECIFIED;
inline constexpr auto x509_v_err_out_of_mem = X509_V_ERR_OUT_OF_MEM;
inline constexpr auto x509_v_err_invalid_call = X509_V_ERR_INVALID_CALL;
inline constexpr auto x509_v_err_store_lookup = X509_V_ERR_STORE_LOOKUP;
inline constexpr auto x509_v_err_cert_not_yet_valid = X509_V_ERR_CERT_NOT_YET_VALID;
inline constexpr auto x509_v_err_cert_has_expired = X509_V_ERR_CERT_HAS_EXPIRED;
inline constexpr auto x509_v_err_cert_signature_failure = X509_V_ERR_CERT_SIGNATURE_FAILURE;
inline constexpr auto x509_v_err_unable_to_get_issuer_cert = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT;
inline constexpr auto x509_v_err_unable_to_get_issuer_cert_locally = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY;
inline constexpr auto x509_v_err_unable_to_verify_leaf_signature = X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE;
inline constexpr auto x509_v_err_depth_zero_self_signed_cert = X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT;
inline constexpr auto x509_v_err_self_signed_cert_in_chain = X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN;
inline constexpr auto x509_v_err_cert_untrusted = X509_V_ERR_CERT_UNTRUSTED;
inline constexpr auto x509_v_err_invalid_ca = X509_V_ERR_INVALID_CA;
inline constexpr auto x509_v_err_invalid_extension = X509_V_ERR_INVALID_EXTENSION;
inline constexpr auto x509_v_err_path_length_exceeded = X509_V_ERR_PATH_LENGTH_EXCEEDED;
inline constexpr auto x509_v_err_invalid_purpose = X509_V_ERR_INVALID_PURPOSE;
inline constexpr auto x509_v_err_keyusage_no_certsign = X509_V_ERR_KEYUSAGE_NO_CERTSIGN;
inline constexpr auto x509_v_err_unhandled_critical_extension = X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION;

inline constexpr auto pkcs7_detached = PKCS7_DETACHED;
inline constexpr auto pkcs7_partial = PKCS7_PARTIAL;
inline constexpr auto cms_binary = CMS_BINARY;
inline constexpr auto cms_detached = CMS_DETACHED;
inline constexpr auto cms_key_param = CMS_KEY_PARAM;
inline constexpr auto cms_noattr = CMS_NOATTR;
inline constexpr auto cms_partial = CMS_PARTIAL;
inline constexpr auto cms_use_keyid = CMS_USE_KEYID;

}
