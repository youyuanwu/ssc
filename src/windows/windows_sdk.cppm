export module ssc.native.windows;
export import :headers;

export namespace ssc::native::windows {

inline constexpr auto BCRYPT_USE_SYSTEM_PREFERRED_RNG = values::bcrypt_use_system_preferred_rng;

#ifdef SSC_ENABLE_CNG
inline constexpr auto CP_UTF8 = values::cp_utf8;
inline constexpr auto MB_ERR_INVALID_CHARS = values::mb_err_invalid_chars;
inline constexpr auto WC_ERR_INVALID_CHARS = values::wc_err_invalid_chars;
inline constexpr auto ERROR_SUCCESS = values::error_success;
inline constexpr auto ERROR_ACCESS_DENIED = values::error_access_denied;
inline constexpr auto ERROR_FILE_NOT_FOUND = values::error_file_not_found;
inline constexpr auto ERROR_PATH_NOT_FOUND = values::error_path_not_found;
inline constexpr auto ERROR_NO_MORE_FILES = values::error_no_more_files;
inline constexpr auto E_ACCESSDENIED = values::e_accessdenied;
inline constexpr auto STATUS_DATA_ERROR = values::status_data_error;
inline constexpr auto STATUS_INVALID_PARAMETER = values::status_invalid_parameter;
inline constexpr auto STATUS_INVALID_SIGNATURE = values::status_invalid_signature;
inline constexpr auto STATUS_UNSUCCESSFUL = values::status_unsuccessful;

inline constexpr auto& BCRYPT_AES_CBC_ALG_HANDLE = values::bcrypt_aes_cbc_alg_handle;
inline constexpr auto& BCRYPT_ECDSA_P256_ALG_HANDLE = values::bcrypt_ecdsa_p256_alg_handle;
inline constexpr auto& BCRYPT_HMAC_SHA256_ALG_HANDLE = values::bcrypt_hmac_sha256_alg_handle;
inline constexpr auto& BCRYPT_HMAC_SHA512_ALG_HANDLE = values::bcrypt_hmac_sha512_alg_handle;
inline constexpr auto& BCRYPT_RSA_ALG_HANDLE = values::bcrypt_rsa_alg_handle;
inline constexpr auto& BCRYPT_SHA256_ALG_HANDLE = values::bcrypt_sha256_alg_handle;
inline constexpr auto& BCRYPT_SHA384_ALG_HANDLE = values::bcrypt_sha384_alg_handle;
inline constexpr auto& BCRYPT_SHA512_ALG_HANDLE = values::bcrypt_sha512_alg_handle;
inline constexpr auto BCRYPT_BLOCK_PADDING = values::bcrypt_block_padding;
inline constexpr auto BCRYPT_HASH_REUSABLE_FLAG = values::bcrypt_hash_reusable_flag;
inline constexpr auto BCRYPT_PAD_OAEP = values::bcrypt_pad_oaep;
inline constexpr auto BCRYPT_PAD_PKCS1 = values::bcrypt_pad_pkcs1;
inline constexpr auto BCRYPT_PAD_PSS = values::bcrypt_pad_pss;
inline constexpr auto BCRYPT_SHA1_ALGORITHM = values::bcrypt_sha1_algorithm;
inline constexpr auto BCRYPT_SHA256_ALGORITHM = values::bcrypt_sha256_algorithm;
inline constexpr auto BCRYPT_ECCPRIVATE_BLOB = values::bcrypt_eccprivate_blob;
inline constexpr auto BCRYPT_ECCPUBLIC_BLOB = values::bcrypt_eccpublic_blob;
inline constexpr auto BCRYPT_ECDH_PUBLIC_P256_MAGIC = values::bcrypt_ecdh_public_p256_magic;
inline constexpr auto BCRYPT_ECDSA_PRIVATE_P256_MAGIC = values::bcrypt_ecdsa_private_p256_magic;
inline constexpr auto BCRYPT_ECDSA_PUBLIC_P256_MAGIC = values::bcrypt_ecdsa_public_p256_magic;
inline constexpr auto BCRYPT_RSAFULLPRIVATE_BLOB = values::bcrypt_rsafullprivate_blob;
inline constexpr auto BCRYPT_RSAPRIVATE_BLOB = values::bcrypt_rsaprivate_blob;
inline constexpr auto BCRYPT_RSAPUBLIC_BLOB = values::bcrypt_rsapublic_blob;
inline constexpr auto BCRYPT_RSAPUBLIC_MAGIC = values::bcrypt_rsapublic_magic;

inline constexpr auto NCRYPT_ALLOW_DECRYPT_FLAG = values::ncrypt_allow_decrypt_flag;
inline constexpr auto NCRYPT_ALLOW_SIGNING_FLAG = values::ncrypt_allow_signing_flag;
inline constexpr auto NCRYPT_KEY_USAGE_PROPERTY = values::ncrypt_key_usage_property;
inline constexpr auto NCRYPT_PAD_OAEP_FLAG = values::ncrypt_pad_oaep_flag;
inline constexpr auto NCRYPT_PAD_PKCS1_FLAG = values::ncrypt_pad_pkcs1_flag;
inline constexpr auto NCRYPT_PAD_PSS_FLAG = values::ncrypt_pad_pss_flag;
inline constexpr auto NCRYPT_SILENT_FLAG = values::ncrypt_silent_flag;
inline constexpr auto NTE_BAD_DATA = values::nte_bad_data;
inline constexpr auto NTE_BAD_KEYSET = values::nte_bad_keyset;
inline constexpr auto NTE_BAD_LEN = values::nte_bad_len;
inline constexpr auto NTE_INVALID_PARAMETER = values::nte_invalid_parameter;
inline constexpr auto NTE_NOT_FOUND = values::nte_not_found;

inline constexpr auto AT_KEYEXCHANGE = values::at_keyexchange;
inline constexpr auto AT_SIGNATURE = values::at_signature;
inline constexpr auto CRYPT_ACQUIRE_NO_HEALING = values::crypt_acquire_no_healing;
inline constexpr auto CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG = values::crypt_acquire_only_ncrypt_key_flag;
inline constexpr auto CRYPT_ACQUIRE_SILENT_FLAG = values::crypt_acquire_silent_flag;
inline constexpr auto CRYPT_DECODE_ALLOC_FLAG = values::crypt_decode_alloc_flag;
inline constexpr auto CRYPT_DECODE_NOCOPY_FLAG = values::crypt_decode_nocopy_flag;
inline constexpr auto CRYPT_ENCODE_ALLOC_FLAG = values::crypt_encode_alloc_flag;
inline constexpr auto CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG = values::crypt_encode_no_signature_byte_reversal_flag;
inline constexpr auto CRYPT_E_EXISTS = values::crypt_e_exists;
inline constexpr auto CRYPT_E_NOT_FOUND = values::crypt_e_not_found;
inline constexpr auto CRYPT_OID_INFO_PUBKEY_SIGN_KEY_FLAG = values::crypt_oid_info_pubkey_sign_key_flag;
inline constexpr auto CRYPT_STRING_BASE64 = values::crypt_string_base64;
inline constexpr auto CRYPT_STRING_NOCR = values::crypt_string_nocr;
inline constexpr auto CRYPT_STRING_STRICT = values::crypt_string_strict;
inline constexpr auto PKCS_7_ASN_ENCODING = values::pkcs_7_asn_encoding;
inline constexpr auto PKCS_RSA_SSA_PSS_TRAILER_FIELD_BC = values::pkcs_rsa_ssa_pss_trailer_field_bc;
inline constexpr auto X509_ASN_ENCODING = values::x509_asn_encoding;

inline constexpr auto& CMS_SIGNER_INFO = values::cms_signer_info;
inline constexpr auto& CNG_RSA_PRIVATE_KEY_BLOB = values::cng_rsa_private_key_blob;
inline constexpr auto& PKCS_CONTENT_INFO = values::pkcs_content_info;
inline constexpr auto& PKCS_CONTENT_INFO_SEQUENCE_OF_ANY = values::pkcs_content_info_sequence_of_any;
inline constexpr auto& PKCS_ENCRYPTED_PRIVATE_KEY_INFO = values::pkcs_encrypted_private_key_info;
inline constexpr auto& PKCS_PRIVATE_KEY_INFO = values::pkcs_private_key_info;
inline constexpr auto& PKCS_RSAES_OAEP_PARAMETERS = values::pkcs_rsaes_oaep_parameters;
inline constexpr auto& PKCS_RSA_SSA_PSS_PARAMETERS = values::pkcs_rsa_ssa_pss_parameters;
inline constexpr auto& X509_ALGORITHM_IDENTIFIER = values::x509_algorithm_identifier;
inline constexpr auto& X509_ALTERNATE_NAME = values::x509_alternate_name;
inline constexpr auto& X509_AUTHORITY_KEY_ID2 = values::x509_authority_key_id2;
inline constexpr auto& X509_BASIC_CONSTRAINTS2 = values::x509_basic_constraints2;
inline constexpr auto& X509_CERT = values::x509_cert;
inline constexpr auto& X509_CERT_TO_BE_SIGNED = values::x509_cert_to_be_signed;
inline constexpr auto& X509_ECC_PRIVATE_KEY = values::x509_ecc_private_key;
inline constexpr auto& X509_ECC_SIGNATURE = values::x509_ecc_signature;
inline constexpr auto& X509_ENHANCED_KEY_USAGE = values::x509_enhanced_key_usage;
inline constexpr auto& X509_INTEGER = values::x509_integer;
inline constexpr auto& X509_KEY_USAGE = values::x509_key_usage;
inline constexpr auto& X509_OBJECT_IDENTIFIER = values::x509_object_identifier;
inline constexpr auto& X509_OCTET_STRING = values::x509_octet_string;
inline constexpr auto& X509_PUBLIC_KEY_INFO = values::x509_public_key_info;
inline constexpr auto& X509_SEQUENCE_OF_ANY = values::x509_sequence_of_any;
inline constexpr auto& X509_UNICODE_NAME = values::x509_unicode_name;

inline constexpr auto& szOID_COUNTRY_NAME = values::oid_country_name;
inline constexpr auto& szOID_ECC_CURVE_P256 = values::oid_ecc_curve_p256;
inline constexpr auto& szOID_ECC_PUBLIC_KEY = values::oid_ecc_public_key;
inline constexpr auto& szOID_ECDSA_SHA256 = values::oid_ecdsa_sha256;
inline constexpr auto& szOID_NIST_AES256_CBC = values::oid_aes256_cbc;
inline constexpr auto& szOID_NIST_sha256 = values::oid_sha256;
inline constexpr auto& PKCS12_PBKDF2_ID_HMAC_SHA256 = values::oid_hmac_sha256;
inline constexpr auto& szOID_PKCS_5_PBES2 = values::oid_pbes2;
inline constexpr auto& szOID_PKCS_5_PBKDF2 = values::oid_pbkdf2;
inline constexpr auto& szOID_RSAES_OAEP = values::oid_oaep;
inline constexpr auto& szOID_RSA_MGF1 = values::oid_mgf1;
inline constexpr auto& szOID_RSA_RSA = values::oid_rsa;
inline constexpr auto& szOID_RSA_SHA256RSA = values::oid_rsa_sha256;
inline constexpr auto& szOID_RSA_SSA_PSS = values::oid_pss;
inline constexpr auto& szOID_RSA_data = values::oid_data;
inline constexpr auto& szOID_RSA_signedData = values::oid_signed_data;

inline constexpr auto CERT_ALT_NAME_DIRECTORY_NAME = values::cert_alt_name_directory_name;
inline constexpr auto CERT_ALT_NAME_DNS_NAME = values::cert_alt_name_dns_name;
inline constexpr auto CERT_ALT_NAME_IP_ADDRESS = values::cert_alt_name_ip_address;
inline constexpr auto CERT_ALT_NAME_RFC822_NAME = values::cert_alt_name_rfc822_name;
inline constexpr auto CERT_ALT_NAME_URL = values::cert_alt_name_url;
inline constexpr auto CERT_FIND_EXISTING = values::cert_find_existing;
inline constexpr auto CERT_FIRST_USER_PROP_ID = values::cert_first_user_prop_id;
inline constexpr auto CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID = values::cert_hcryptprov_or_ncrypt_key_handle_prop_id;
inline constexpr auto CERT_KEY_CONTEXT_PROP_ID = values::cert_key_context_prop_id;
inline constexpr auto CERT_KEY_PROV_HANDLE_PROP_ID = values::cert_key_prov_handle_prop_id;
inline constexpr auto CERT_KEY_PROV_INFO_PROP_ID = values::cert_key_prov_info_prop_id;
inline constexpr auto CERT_KEY_SPEC_PROP_ID = values::cert_key_spec_prop_id;
inline constexpr auto CERT_NAME_ATTR_TYPE = values::cert_name_attr_type;
inline constexpr auto CERT_NAME_ISSUER_FLAG = values::cert_name_issuer_flag;
inline constexpr auto CERT_NCRYPT_KEY_HANDLE_PROP_ID = values::cert_ncrypt_key_handle_prop_id;
inline constexpr auto CERT_RDN_PRINTABLE_STRING = values::cert_rdn_printable_string;
inline constexpr auto CERT_RDN_UTF8_STRING = values::cert_rdn_utf8_string;
inline constexpr auto CERT_STORE_ADD_ALWAYS = values::cert_store_add_always;
inline constexpr auto CERT_STORE_ADD_NEW = values::cert_store_add_new;
inline constexpr auto CERT_STORE_CTRL_AUTO_RESYNC = values::cert_store_ctrl_auto_resync;
inline constexpr auto CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG = values::cert_store_defer_close_until_last_free_flag;
inline constexpr auto CERT_STORE_ENUM_ARCHIVED_FLAG = values::cert_store_enum_archived_flag;
inline constexpr auto CERT_STORE_OPEN_EXISTING_FLAG = values::cert_store_open_existing_flag;
inline constexpr auto& CERT_STORE_PROV_MEMORY = values::cert_store_prov_memory;
inline constexpr auto& CERT_STORE_PROV_SYSTEM_W = values::cert_store_prov_system_w;
inline constexpr auto CERT_STORE_READONLY_FLAG = values::cert_store_readonly_flag;
inline constexpr auto CERT_STORE_SAVE_AS_PKCS7 = values::cert_store_save_as_pkcs7;
inline constexpr auto CERT_STORE_SAVE_TO_MEMORY = values::cert_store_save_to_memory;
inline constexpr auto CERT_SYSTEM_STORE_CURRENT_USER = values::cert_system_store_current_user;
inline constexpr auto CERT_SYSTEM_STORE_LOCAL_MACHINE = values::cert_system_store_local_machine;
inline constexpr auto CERT_V1 = values::cert_v1;
inline constexpr auto CERT_V3 = values::cert_v3;

inline constexpr auto CERT_ID_ISSUER_SERIAL_NUMBER = values::cert_id_issuer_serial_number;
inline constexpr auto CERT_ID_KEY_IDENTIFIER = values::cert_id_key_identifier;
inline constexpr auto CMSG_CONTENT_PARAM = values::cmsg_content_param;
inline constexpr auto CMSG_ENVELOPED = values::cmsg_enveloped;
inline constexpr auto CMSG_KEY_TRANS_RECIPIENT = values::cmsg_key_trans_recipient;
inline constexpr auto CMSG_SIGNER_INFO_V1 = values::cmsg_signer_info_v1;

#endif

}
