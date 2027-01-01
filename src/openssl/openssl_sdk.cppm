export module ssc.native.openssl;
export import :headers;

export namespace ssc::native::openssl {

#ifdef SSC_ENABLE_TLS_OPENSSL
inline constexpr auto SSL_VERIFY_PEER = values::ssl_verify_peer;
inline constexpr auto SSL_VERIFY_FAIL_IF_NO_PEER_CERT = values::ssl_verify_fail_if_no_peer_cert;
inline constexpr auto SSL_OP_NO_TICKET = values::ssl_op_no_ticket;
inline constexpr auto SSL_OP_NO_RENEGOTIATION = values::ssl_op_no_renegotiation;
inline constexpr auto SSL_SESS_CACHE_OFF = values::ssl_sess_cache_off;
inline constexpr auto SSL_CB_WRITE_ALERT = values::ssl_cb_write_alert;
inline constexpr auto ERR_LIB_SSL = values::err_lib_ssl;
inline constexpr auto SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE = values::ssl_r_peer_did_not_return_a_certificate;
inline constexpr auto X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS = values::x509_check_flag_no_partial_wildcards;
inline constexpr auto X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT = values::x509_check_flag_always_check_subject;
inline constexpr auto X509_CHECK_FLAG_NEVER_CHECK_SUBJECT = values::x509_check_flag_never_check_subject;
inline constexpr auto X509_V_ERR_HOSTNAME_MISMATCH = values::x509_v_err_hostname_mismatch;
inline constexpr auto X509_V_ERR_IP_ADDRESS_MISMATCH = values::x509_v_err_ip_address_mismatch;
inline constexpr auto X509_V_ERR_APPLICATION_VERIFICATION = values::x509_v_err_application_verification;
inline constexpr auto SSL_CTRL_MODE = values::ssl_ctrl_mode;
inline constexpr auto SSL_MODE_NO_AUTO_CHAIN = values::ssl_mode_no_auto_chain;
inline constexpr auto X509_PURPOSE_SSL_CLIENT = values::x509_purpose_ssl_client;
inline constexpr auto X509_PURPOSE_SSL_SERVER = values::x509_purpose_ssl_server;
inline constexpr auto X509_PURPOSE_ANY = values::x509_purpose_any;
inline constexpr auto XKU_ANYEKU = values::xku_anyeku;
#endif

inline constexpr auto ERR_LIB_CMS = values::err_lib_cms;
inline constexpr auto ERR_LIB_EVP = values::err_lib_evp;
inline constexpr auto ERR_LIB_PROV = values::err_lib_prov;
inline constexpr auto ERR_LIB_RSA = values::err_lib_rsa;
inline constexpr auto ERR_R_EVP_LIB = values::err_r_evp_lib;
inline constexpr auto CMS_R_CMS_LIB = values::cms_r_cms_lib;
inline constexpr auto EVP_R_BAD_DECRYPT = values::evp_r_bad_decrypt;
inline constexpr auto PROV_R_BAD_DECRYPT = values::prov_r_bad_decrypt;
inline constexpr auto PROV_R_FAILED_TO_DECRYPT = values::prov_r_failed_to_decrypt;
inline constexpr auto RSA_R_DATA_TOO_LARGE_FOR_MODULUS = values::rsa_r_data_too_large_for_modulus;
inline constexpr auto RSA_R_OAEP_DECODING_ERROR = values::rsa_r_oaep_decoding_error;
inline constexpr auto RSA_R_PADDING_CHECK_FAILED = values::rsa_r_padding_check_failed;

inline constexpr auto EVP_MAX_MD_SIZE = values::evp_max_md_size;

inline constexpr auto EVP_PKEY_EC = values::evp_pkey_ec;
inline constexpr auto EVP_PKEY_RSA = values::evp_pkey_rsa;
inline constexpr auto EVP_PKEY_RSA_PSS = values::evp_pkey_rsa_pss;
inline constexpr auto RSA_PKCS1_OAEP_PADDING = values::rsa_pkcs1_oaep_padding;
inline constexpr auto RSA_PKCS1_PADDING = values::rsa_pkcs1_padding;
inline constexpr auto RSA_PKCS1_PSS_PADDING = values::rsa_pkcs1_pss_padding;
inline constexpr auto RSA_PSS_SALTLEN_DIGEST = values::rsa_pss_saltlen_digest;

inline constexpr auto MBSTRING_UTF8 = values::mbstring_utf8;
inline constexpr auto V_ASN1_BMPSTRING = values::v_asn1_bmpstring;
inline constexpr auto V_ASN1_IA5STRING = values::v_asn1_ia5string;
inline constexpr auto V_ASN1_NEG_INTEGER = values::v_asn1_neg_integer;
inline constexpr auto V_ASN1_INTEGER = values::v_asn1_integer;
inline constexpr auto V_ASN1_NUMERICSTRING = values::v_asn1_numericstring;
inline constexpr auto V_ASN1_OCTET_STRING = values::v_asn1_octet_string;
inline constexpr auto V_ASN1_PRINTABLESTRING = values::v_asn1_printablestring;
inline constexpr auto V_ASN1_T61STRING = values::v_asn1_t61string;
inline constexpr auto V_ASN1_UNIVERSALSTRING = values::v_asn1_universalstring;
inline constexpr auto V_ASN1_UTF8STRING = values::v_asn1_utf8string;
inline constexpr auto V_ASN1_VISIBLESTRING = values::v_asn1_visiblestring;
inline constexpr auto NID_undef = values::nid_undef;
inline constexpr auto NID_commonName = values::nid_common_name;
inline constexpr auto NID_aes_256_cbc = values::nid_aes_256_cbc;
inline constexpr auto NID_X9_62_prime256v1 = values::nid_p256;
inline constexpr auto NID_basic_constraints = values::nid_basic_constraints;
inline constexpr auto NID_ext_key_usage = values::nid_ext_key_usage;
inline constexpr auto NID_info_access = values::nid_info_access;
inline constexpr auto NID_crl_distribution_points = values::nid_crl_distribution_points;
inline constexpr auto NID_hmacWithSHA256 = values::nid_hmac_sha256;
inline constexpr auto NID_key_usage = values::nid_key_usage;
inline constexpr auto NID_crl_reason = values::nid_crl_reason;
inline constexpr auto NID_crl_number = values::nid_crl_number;
inline constexpr auto NID_authority_key_identifier = values::nid_authority_key_identifier;
inline constexpr auto NID_subject_alt_name = values::nid_subject_alt_name;
inline constexpr auto NID_subject_key_identifier = values::nid_subject_key_identifier;

inline constexpr auto GEN_DIRNAME = values::gen_dirname;
inline constexpr auto GEN_DNS = values::gen_dns;
inline constexpr auto GEN_EMAIL = values::gen_email;
inline constexpr auto GEN_IPADD = values::gen_ipadd;
inline constexpr auto GEN_URI = values::gen_uri;
inline constexpr auto X509V3_ADD_DEFAULT = values::x509v3_add_default;
inline constexpr auto X509_V_OK = values::x509_v_ok;
inline constexpr auto X509_V_ERR_CERT_REVOKED = values::x509_v_err_cert_revoked;
inline constexpr auto X509_V_ERR_CERT_REJECTED = values::x509_v_err_cert_rejected;
inline constexpr auto X509_V_ERR_CA_MD_TOO_WEAK = values::x509_v_err_ca_md_too_weak;
inline constexpr auto ERR_R_MALLOC_FAILURE = values::err_r_malloc_failure;
inline constexpr auto X509_V_ERR_UNSPECIFIED = values::x509_v_err_unspecified;
inline constexpr auto X509_V_ERR_OUT_OF_MEM = values::x509_v_err_out_of_mem;
inline constexpr auto X509_V_ERR_INVALID_CALL = values::x509_v_err_invalid_call;
inline constexpr auto X509_V_ERR_STORE_LOOKUP = values::x509_v_err_store_lookup;
inline constexpr auto X509_V_ERR_CERT_NOT_YET_VALID = values::x509_v_err_cert_not_yet_valid;
inline constexpr auto X509_V_ERR_CERT_HAS_EXPIRED = values::x509_v_err_cert_has_expired;
inline constexpr auto X509_V_ERR_CERT_SIGNATURE_FAILURE = values::x509_v_err_cert_signature_failure;
inline constexpr auto X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT = values::x509_v_err_unable_to_get_issuer_cert;
inline constexpr auto X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY = values::x509_v_err_unable_to_get_issuer_cert_locally;
inline constexpr auto X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE = values::x509_v_err_unable_to_verify_leaf_signature;
inline constexpr auto X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT = values::x509_v_err_depth_zero_self_signed_cert;
inline constexpr auto X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN = values::x509_v_err_self_signed_cert_in_chain;
inline constexpr auto X509_V_ERR_CERT_UNTRUSTED = values::x509_v_err_cert_untrusted;
inline constexpr auto X509_V_ERR_INVALID_CA = values::x509_v_err_invalid_ca;
inline constexpr auto X509_V_ERR_INVALID_EXTENSION = values::x509_v_err_invalid_extension;
inline constexpr auto X509_V_ERR_PATH_LENGTH_EXCEEDED = values::x509_v_err_path_length_exceeded;
inline constexpr auto X509_V_ERR_INVALID_PURPOSE = values::x509_v_err_invalid_purpose;
inline constexpr auto X509_V_ERR_KEYUSAGE_NO_CERTSIGN = values::x509_v_err_keyusage_no_certsign;
inline constexpr auto X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION = values::x509_v_err_unhandled_critical_extension;

inline constexpr auto PKCS7_DETACHED = values::pkcs7_detached;
inline constexpr auto PKCS7_PARTIAL = values::pkcs7_partial;
inline constexpr auto CMS_BINARY = values::cms_binary;
inline constexpr auto CMS_DETACHED = values::cms_detached;
inline constexpr auto CMS_KEY_PARAM = values::cms_key_param;
inline constexpr auto CMS_NOATTR = values::cms_noattr;
inline constexpr auto CMS_PARTIAL = values::cms_partial;
inline constexpr auto CMS_USE_KEYID = values::cms_use_keyid;

}
