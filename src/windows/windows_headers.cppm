module;

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define WIN32_NO_STATUS
#define CMSG_ENVELOPED_ENCODE_INFO_HAS_CMS_FIELDS
#define CRYPT_OID_INFO_HAS_EXTRA_FIELDS
#include <windows.h>
#include <ws2tcpip.h>
#include <sddl.h>
#undef WIN32_NO_STATUS
#include <bcrypt.h>
#ifdef SSC_ENABLE_CNG
#include <ntstatus.h>
#include <ncrypt.h>
#include <wincrypt.h>
#ifdef SSC_ENABLE_TLS_SCHANNEL
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#include <winternl.h>
#include <security.h>
#include <schannel.h>
#endif

#if NTDDI_VERSION < NTDDI_WINTHRESHOLD
#error SSC CNG requires a Windows 10 or Windows Server 2016 target or newer
#endif
#endif

export module ssc.native.windows:headers;

export namespace ssc::native::windows {

// OS randomness and private file publication also apply to OpenSSL-only builds.
using ::PUCHAR, ::ULONG, ::BCryptGenRandom;
using ::DWORD, ::GetLastError, ::LocalFree, ::CloseHandle;
using ::GetEnvironmentVariableW, ::SetLastError;
using ::inet_pton;
using ::SECURITY_ATTRIBUTES, ::ConvertStringSecurityDescriptorToSecurityDescriptorW;
using ::CreateFileW, ::WriteFile, ::FlushFileBuffers, ::GetVolumeInformationByHandleW;
using ::SetFileInformationByHandle, ::FILE_RENAME_INFO, ::FileRenameInfo, ::FILE_DISPOSITION_INFO, ::FileDispositionInfo;
inline bool (BCRYPT_SUCCESS)(NTSTATUS status) noexcept { return BCRYPT_SUCCESS(status); }
#undef SecureZeroMemory
inline void* SecureZeroMemory(void* data, SIZE_T size) noexcept { return RtlSecureZeroMemory(data, size); }

#ifdef SSC_ENABLE_CNG
using ::BOOL, ::BYTE, ::FILETIME, ::LPCSTR, ::LPCWSTR, ::LPSTR, ::NTSTATUS, ::PBYTE;
using ::SECURITY_STATUS, ::ULONGLONG;
#ifdef SSC_ENABLE_TLS_SCHANNEL
using ::CredHandle, ::CtxtHandle, ::SCH_CREDENTIALS, ::TimeStamp;
using ::AcquireCredentialsHandleW, ::FreeCredentialsHandle, ::QueryContextAttributesW, ::DeleteSecurityContext;
using ::SecPkgContext_SessionInfo;
void (SecInvalidateHandle)(CtxtHandle* handle) { SecInvalidateHandle(handle); }
bool (SecIsValidHandle)(CtxtHandle* handle) { return SecIsValidHandle(handle); }
#endif
using ::MultiByteToWideChar, ::WideCharToMultiByte;

using ::BCRYPT_ALG_HANDLE, ::BCRYPT_HASH_HANDLE, ::BCRYPT_KEY_HANDLE, ::BCRYPT_ECCKEY_BLOB, ::BCRYPT_RSAKEY_BLOB;
using ::BCRYPT_OAEP_PADDING_INFO, ::BCRYPT_PKCS1_PADDING_INFO, ::BCRYPT_PSS_PADDING_INFO;
using ::BCryptCreateHash, ::BCryptDestroyHash, ::BCryptFinishHash, ::BCryptHash, ::BCryptHashData;
using ::BCryptDecrypt, ::BCryptDeriveKeyPBKDF2, ::BCryptEncrypt, ::BCryptSignHash, ::BCryptVerifySignature;
using ::BCryptDestroyKey, ::BCryptExportKey, ::BCryptFinalizeKeyPair, ::BCryptGenerateKeyPair;
using ::BCryptGenerateSymmetricKey, ::BCryptImportKeyPair;

using ::NCRYPT_KEY_HANDLE, ::NCryptDecrypt, ::NCryptExportKey, ::NCryptFreeObject, ::NCryptGetProperty, ::NCryptSignHash;
using ::NCRYPT_HANDLE, ::NCryptOpenStorageProvider, ::NCryptImportKey, ::NCryptSetProperty, ::NCryptFinalizeKey;
using ::NCryptCreatePersistedKey, ::NCryptOpenKey, ::NCryptDeleteKey;
using ::CERT_KEY_CONTEXT, ::CRYPT_KEY_PROV_INFO, ::PKCS12_PBES2_EXPORT_PARAMS, ::PFXExportCertStoreEx, ::PFXVerifyPassword;

using ::CRYPT_ALGORITHM_IDENTIFIER, ::CRYPT_BIT_BLOB, ::CRYPT_DATA_BLOB, ::CRYPT_DER_BLOB, ::CRYPT_SEQUENCE_OF_ANY;
using ::CRYPT_ECC_PRIVATE_KEY_INFO, ::CRYPT_ENCRYPTED_PRIVATE_KEY_INFO, ::CRYPT_PRIVATE_KEY_INFO;
using ::CRYPT_RSAES_OAEP_PARAMETERS, ::CRYPT_RSA_SSA_PSS_PARAMETERS;
using ::CryptAcquireCertificatePrivateKey, ::CryptBinaryToStringA, ::CryptStringToBinaryA;
using ::CryptDecodeObjectEx, ::CryptEncodeObject, ::CryptEncodeObjectEx, ::CryptHashCertificate2;
using ::CryptExportPublicKeyInfoEx, ::CryptExportPublicKeyInfoFromBCryptKeyHandle, ::CryptImportPublicKeyInfoEx2;

using ::CERT_ALT_NAME_ENTRY, ::CERT_ALT_NAME_INFO, ::CERT_AUTHORITY_KEY_ID2_INFO, ::CERT_BASIC_CONSTRAINTS2_INFO;
using ::CERT_CONTEXT, ::CERT_ECC_SIGNATURE, ::CERT_ENHKEY_USAGE, ::CERT_EXTENSION, ::CERT_INFO, ::CERT_NAME_INFO;
using ::CERT_PUBLIC_KEY_INFO, ::CERT_RDN, ::CERT_RDN_ATTR, ::CERT_SIGNED_CONTENT_INFO, ::HCERTSTORE, ::PCCERT_CONTEXT;
using ::CertAddCertificateContextToStore, ::CertAddCertificateLinkToStore, ::CertAddEncodedCertificateToStore;
using ::CertCloseStore, ::CertControlStore;
using ::HCERTCHAINENGINE, ::CERT_CHAIN_ENGINE_CONFIG, ::CERT_CHAIN_PARA, ::CERT_CHAIN_CONTEXT, ::PCCERT_CHAIN_CONTEXT;
using ::CERT_CHAIN_POLICY_PARA, ::CERT_CHAIN_POLICY_STATUS, ::CertVerifyCertificateChainPolicy;
using ::SSL_EXTRA_CERT_CHAIN_POLICY_PARA;
using ::CertCreateCertificateChainEngine, ::CertFreeCertificateChainEngine, ::CertGetCertificateChain, ::CertFreeCertificateChain;
using ::CertCreateCertificateContext, ::CertDeleteCertificateFromStore, ::CertDuplicateCertificateContext;
using ::CRL_CONTEXT, ::CRL_ENTRY, ::CRL_INFO, ::CertCreateCRLContext, ::CertFreeCRLContext, ::CryptVerifyCertificateSignatureEx;
using ::CryptFindOIDInfo, ::CryptGetObjectUrl;
using ::CertEnumCertificateContextProperties, ::CertEnumCertificatesInStore, ::CertFindCertificateInStore;
using ::CertFindExtension, ::CertFreeCertificateContext, ::CertGetCertificateContextProperty, ::CertGetNameStringW;
using ::CertGetPublicKeyLength, ::CertOpenStore, ::CertSaveStore, ::CertSetCertificateContextProperty;
inline bool (IS_CERT_RDN_CHAR_STRING)(DWORD type) noexcept { return IS_CERT_RDN_CHAR_STRING(type); }

using ::CMSG_ENVELOPED_ENCODE_INFO, ::CMSG_KEY_TRANS_RECIPIENT_ENCODE_INFO;
using ::CMSG_RECIPIENT_ENCODE_INFO, ::CRYPT_CONTENT_INFO, ::CRYPT_CONTENT_INFO_SEQUENCE_OF_ANY;
using ::CryptMsgClose, ::CryptMsgGetParam, ::CryptMsgOpenToEncode, ::CryptMsgUpdate;
#endif

}

// Capture object-like macros for the macro-free primary interface.
namespace ssc::native::windows::values {

inline constexpr auto bcrypt_use_system_preferred_rng = BCRYPT_USE_SYSTEM_PREFERRED_RNG;
inline constexpr auto af_inet6 = AF_INET6;
inline constexpr auto sddl_revision_1 = SDDL_REVISION_1;
inline constexpr auto error_envvar_not_found = ERROR_ENVVAR_NOT_FOUND;
inline constexpr auto generic_write = GENERIC_WRITE;
inline constexpr auto delete_access = DELETE;
inline constexpr auto create_new = CREATE_NEW;
inline constexpr auto max_path = MAX_PATH;
inline constexpr auto file_persistent_acls = FILE_PERSISTENT_ACLS;
inline const auto invalid_handle_value = INVALID_HANDLE_VALUE;

#ifdef SSC_ENABLE_TLS_SCHANNEL
inline constexpr auto unisp_name_w = UNISP_NAME_W;
inline constexpr auto sch_credentials_version = SCH_CREDENTIALS_VERSION;
inline constexpr auto sch_cred_cache_only_url_retrieval_on_create = SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE;
inline constexpr auto sch_cred_cache_only_url_retrieval = SCH_CRED_CACHE_ONLY_URL_RETRIEVAL;
inline constexpr auto sch_cred_manual_cred_validation = SCH_CRED_MANUAL_CRED_VALIDATION;
inline constexpr auto sch_cred_no_default_creds = SCH_CRED_NO_DEFAULT_CREDS;
inline constexpr auto sch_cred_no_system_mapper = SCH_CRED_NO_SYSTEM_MAPPER;
inline constexpr auto sch_cred_disable_reconnects = SCH_CRED_DISABLE_RECONNECTS;
inline constexpr auto isc_req_replay_detect = ISC_REQ_REPLAY_DETECT;
inline constexpr auto isc_req_sequence_detect = ISC_REQ_SEQUENCE_DETECT;
inline constexpr auto isc_req_stream = ISC_REQ_STREAM;
inline constexpr auto isc_req_confidentiality = ISC_REQ_CONFIDENTIALITY;
inline constexpr auto isc_req_manual_cred_validation = ISC_REQ_MANUAL_CRED_VALIDATION;
inline constexpr auto asc_req_replay_detect = ASC_REQ_REPLAY_DETECT;
inline constexpr auto asc_req_sequence_detect = ASC_REQ_SEQUENCE_DETECT;
inline constexpr auto asc_req_extended_error = ASC_REQ_EXTENDED_ERROR;
inline constexpr auto asc_req_stream = ASC_REQ_STREAM;
inline constexpr auto asc_req_confidentiality = ASC_REQ_CONFIDENTIALITY;
inline constexpr auto asc_req_mutual_auth = ASC_REQ_MUTUAL_AUTH;
inline constexpr auto sch_send_aux_record = SCH_SEND_AUX_RECORD;
inline constexpr auto sch_use_strong_crypto = SCH_USE_STRONG_CRYPTO;
inline constexpr auto secpkg_cred_inbound = SECPKG_CRED_INBOUND;
inline constexpr auto secpkg_cred_outbound = SECPKG_CRED_OUTBOUND;
inline constexpr auto secpkg_attr_remote_cert_context = SECPKG_ATTR_REMOTE_CERT_CONTEXT;
inline constexpr auto secpkg_attr_session_info = SECPKG_ATTR_SESSION_INFO;
inline constexpr auto ssl_session_reconnect = SSL_SESSION_RECONNECT;
inline constexpr auto sec_e_invalid_handle = SEC_E_INVALID_HANDLE;
inline constexpr auto sec_e_no_credentials = SEC_E_NO_CREDENTIALS;
#endif

#ifdef SSC_ENABLE_CNG
inline constexpr auto cp_utf8 = CP_UTF8;
inline constexpr auto cert_chain_disable_aia = CERT_CHAIN_DISABLE_AIA;
inline constexpr auto cert_chain_disable_auth_root_auto_update = CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
inline constexpr auto cert_chain_cache_only_url_retrieval = CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
inline constexpr auto usage_match_type_and = USAGE_MATCH_TYPE_AND;
inline const auto cert_chain_policy_base = CERT_CHAIN_POLICY_BASE;
inline const auto cert_chain_policy_ssl = CERT_CHAIN_POLICY_SSL;
inline constexpr auto cert_e_cn_no_match = static_cast<DWORD>(CERT_E_CN_NO_MATCH);
inline constexpr auto cert_chain_policy_allow_unknown_ca_flag = CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG;
inline constexpr auto cert_chain_policy_ignore_all_not_time_valid_flags = CERT_CHAIN_POLICY_IGNORE_ALL_NOT_TIME_VALID_FLAGS;
inline constexpr auto cert_chain_policy_ignore_not_time_nested_flag = CERT_CHAIN_POLICY_IGNORE_NOT_TIME_NESTED_FLAG;
inline constexpr auto cert_chain_policy_ignore_invalid_basic_constraints_flag = CERT_CHAIN_POLICY_IGNORE_INVALID_BASIC_CONSTRAINTS_FLAG;
inline constexpr auto cert_chain_policy_ignore_wrong_usage_flag = CERT_CHAIN_POLICY_IGNORE_WRONG_USAGE_FLAG;
inline constexpr auto cert_chain_policy_ignore_invalid_policy_flag = CERT_CHAIN_POLICY_IGNORE_INVALID_POLICY_FLAG;
inline constexpr auto cert_chain_policy_ignore_all_rev_unknown_flags = CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS;
inline constexpr auto cert_chain_policy_ignore_not_supported_critical_ext_flag = CERT_CHAIN_POLICY_IGNORE_NOT_SUPPORTED_CRITICAL_EXT_FLAG;
inline constexpr auto authtype_server = AUTHTYPE_SERVER;
inline constexpr auto mb_err_invalid_chars = MB_ERR_INVALID_CHARS;
inline constexpr auto wc_err_invalid_chars = WC_ERR_INVALID_CHARS;
inline constexpr auto error_success = ERROR_SUCCESS;
inline constexpr auto error_invalid_password = ERROR_INVALID_PASSWORD;
inline constexpr auto ms_key_storage_provider = MS_KEY_STORAGE_PROVIDER;
inline constexpr auto ncrypt_machine_key_flag = NCRYPT_MACHINE_KEY_FLAG;
inline constexpr auto ncrypt_provider_handle_property = NCRYPT_PROVIDER_HANDLE_PROPERTY;
inline constexpr auto ncrypt_name_property = NCRYPT_NAME_PROPERTY;
inline constexpr auto ncrypt_max_name_length_property = NCRYPT_MAX_NAME_LENGTH_PROPERTY;
inline constexpr auto ncrypt_key_type_property = NCRYPT_KEY_TYPE_PROPERTY;
inline constexpr auto nte_not_supported = NTE_NOT_SUPPORTED;
inline constexpr auto nte_buffer_too_small = NTE_BUFFER_TOO_SMALL;
inline constexpr auto ncrypt_persist_flag = NCRYPT_PERSIST_FLAG;
inline constexpr auto ncrypt_rsa_algorithm = NCRYPT_RSA_ALGORITHM;
inline constexpr auto ncrypt_ecdsa_p256_algorithm = NCRYPT_ECDSA_P256_ALGORITHM;
inline constexpr auto ncrypt_algorithm_group_property = NCRYPT_ALGORITHM_GROUP_PROPERTY;
inline constexpr auto ncrypt_rsa_algorithm_group = NCRYPT_RSA_ALGORITHM_GROUP;
inline constexpr auto ncrypt_ecdsa_algorithm_group = NCRYPT_ECDSA_ALGORITHM_GROUP;
inline constexpr auto ncrypt_ecdh_algorithm_group = NCRYPT_ECDH_ALGORITHM_GROUP;
inline constexpr auto ncrypt_public_length_property = NCRYPT_PUBLIC_LENGTH_PROPERTY;
inline constexpr auto ncrypt_length_property = NCRYPT_LENGTH_PROPERTY;
inline constexpr auto nte_exists = NTE_EXISTS;
inline constexpr auto ncrypt_pkcs8_private_key_blob = NCRYPT_PKCS8_PRIVATE_KEY_BLOB;
inline constexpr auto ncrypt_do_not_finalize_flag = NCRYPT_DO_NOT_FINALIZE_FLAG;
inline constexpr auto ncrypt_export_policy_property = NCRYPT_EXPORT_POLICY_PROPERTY;
inline constexpr auto ncrypt_allow_export_flag = NCRYPT_ALLOW_EXPORT_FLAG;
inline constexpr auto cert_ncrypt_key_spec = CERT_NCRYPT_KEY_SPEC;
inline constexpr auto export_private_keys = EXPORT_PRIVATE_KEYS;
inline constexpr auto report_not_able_to_export_private_key = REPORT_NOT_ABLE_TO_EXPORT_PRIVATE_KEY;
inline constexpr auto pkcs12_export_silent = PKCS12_EXPORT_SILENT;
inline constexpr auto pkcs12_export_pbes2_params = PKCS12_EXPORT_PBES2_PARAMS;
inline constexpr auto pkcs12_encrypt_certificates = PKCS12_ENCRYPT_CERTIFICATES;
inline constexpr wchar_t pkcs12_pbes2_alg_aes256_sha256[] = PKCS12_PBES2_ALG_AES256_SHA256;
inline constexpr auto error_access_denied = ERROR_ACCESS_DENIED;
inline constexpr auto error_file_not_found = ERROR_FILE_NOT_FOUND;
inline constexpr auto error_path_not_found = ERROR_PATH_NOT_FOUND;
inline constexpr auto error_no_more_files = ERROR_NO_MORE_FILES;
inline constexpr auto e_accessdenied = E_ACCESSDENIED;
inline constexpr auto status_data_error = STATUS_DATA_ERROR;
inline constexpr auto status_invalid_parameter = STATUS_INVALID_PARAMETER;
inline constexpr auto status_invalid_signature = STATUS_INVALID_SIGNATURE;
inline constexpr auto status_unsuccessful = STATUS_UNSUCCESSFUL;

// SDK pseudo-handles and Crypt32 object IDs are integer-to-pointer casts, not constexpr.
inline const auto bcrypt_aes_cbc_alg_handle = BCRYPT_AES_CBC_ALG_HANDLE;
inline const auto bcrypt_ecdsa_p256_alg_handle = BCRYPT_ECDSA_P256_ALG_HANDLE;
inline const auto bcrypt_hmac_sha256_alg_handle = BCRYPT_HMAC_SHA256_ALG_HANDLE;
inline const auto bcrypt_hmac_sha512_alg_handle = BCRYPT_HMAC_SHA512_ALG_HANDLE;
inline const auto bcrypt_rsa_alg_handle = BCRYPT_RSA_ALG_HANDLE;
inline const auto bcrypt_sha256_alg_handle = BCRYPT_SHA256_ALG_HANDLE;
inline const auto bcrypt_sha384_alg_handle = BCRYPT_SHA384_ALG_HANDLE;
inline const auto bcrypt_sha512_alg_handle = BCRYPT_SHA512_ALG_HANDLE;
inline constexpr auto bcrypt_block_padding = BCRYPT_BLOCK_PADDING;
inline constexpr auto bcrypt_hash_reusable_flag = BCRYPT_HASH_REUSABLE_FLAG;
inline constexpr auto bcrypt_pad_oaep = BCRYPT_PAD_OAEP;
inline constexpr auto bcrypt_pad_pkcs1 = BCRYPT_PAD_PKCS1;
inline constexpr auto bcrypt_pad_pss = BCRYPT_PAD_PSS;
inline constexpr auto bcrypt_sha1_algorithm = BCRYPT_SHA1_ALGORITHM;
inline constexpr auto bcrypt_sha256_algorithm = BCRYPT_SHA256_ALGORITHM;
inline constexpr auto bcrypt_eccprivate_blob = BCRYPT_ECCPRIVATE_BLOB;
inline constexpr auto bcrypt_eccpublic_blob = BCRYPT_ECCPUBLIC_BLOB;
inline constexpr auto bcrypt_ecdh_public_p256_magic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
inline constexpr auto bcrypt_ecdsa_private_p256_magic = BCRYPT_ECDSA_PRIVATE_P256_MAGIC;
inline constexpr auto bcrypt_ecdsa_public_p256_magic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
inline constexpr auto bcrypt_rsafullprivate_blob = BCRYPT_RSAFULLPRIVATE_BLOB;
inline constexpr auto bcrypt_rsaprivate_blob = BCRYPT_RSAPRIVATE_BLOB;
inline constexpr auto bcrypt_rsapublic_blob = BCRYPT_RSAPUBLIC_BLOB;
inline constexpr auto bcrypt_rsapublic_magic = BCRYPT_RSAPUBLIC_MAGIC;

inline constexpr auto ncrypt_allow_decrypt_flag = NCRYPT_ALLOW_DECRYPT_FLAG;
inline constexpr auto ncrypt_allow_signing_flag = NCRYPT_ALLOW_SIGNING_FLAG;
inline constexpr auto ncrypt_key_usage_property = NCRYPT_KEY_USAGE_PROPERTY;
inline constexpr auto ncrypt_pad_oaep_flag = NCRYPT_PAD_OAEP_FLAG;
inline constexpr auto ncrypt_pad_pkcs1_flag = NCRYPT_PAD_PKCS1_FLAG;
inline constexpr auto ncrypt_pad_pss_flag = NCRYPT_PAD_PSS_FLAG;
inline constexpr auto ncrypt_silent_flag = NCRYPT_SILENT_FLAG;
inline constexpr auto nte_bad_data = NTE_BAD_DATA;
inline constexpr auto nte_bad_signature = NTE_BAD_SIGNATURE;
inline constexpr auto crypt_verify_cert_sign_subject_crl = CRYPT_VERIFY_CERT_SIGN_SUBJECT_CRL;
inline constexpr auto crypt_verify_cert_sign_issuer_pubkey = CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY;
inline constexpr auto nte_bad_keyset = NTE_BAD_KEYSET;
inline constexpr auto nte_bad_len = NTE_BAD_LEN;
inline constexpr auto nte_invalid_parameter = NTE_INVALID_PARAMETER;
inline constexpr auto nte_not_found = NTE_NOT_FOUND;

inline constexpr auto at_keyexchange = AT_KEYEXCHANGE;
inline constexpr auto at_signature = AT_SIGNATURE;
inline constexpr auto crypt_acquire_no_healing = CRYPT_ACQUIRE_NO_HEALING;
inline constexpr auto crypt_acquire_only_ncrypt_key_flag = CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG;
inline constexpr auto crypt_acquire_silent_flag = CRYPT_ACQUIRE_SILENT_FLAG;
inline constexpr auto crypt_decode_alloc_flag = CRYPT_DECODE_ALLOC_FLAG;
inline constexpr auto crypt_decode_nocopy_flag = CRYPT_DECODE_NOCOPY_FLAG;
inline constexpr auto crypt_encode_alloc_flag = CRYPT_ENCODE_ALLOC_FLAG;
inline constexpr auto crypt_encode_no_signature_byte_reversal_flag = CRYPT_ENCODE_NO_SIGNATURE_BYTE_REVERSAL_FLAG;
inline constexpr auto crypt_e_exists = CRYPT_E_EXISTS;
inline constexpr auto crypt_e_not_found = CRYPT_E_NOT_FOUND;
inline constexpr auto crypt_get_url_from_extension = CRYPT_GET_URL_FROM_EXTENSION;
inline const auto url_oid_certificate_ocsp_and_crl_dist_point = URL_OID_CERTIFICATE_OCSP_AND_CRL_DIST_POINT;
inline constexpr auto crypt_oid_info_pubkey_sign_key_flag = CRYPT_OID_INFO_PUBKEY_SIGN_KEY_FLAG;
inline constexpr auto crypt_oid_info_oid_key = CRYPT_OID_INFO_OID_KEY;
inline constexpr auto crypt_sign_alg_oid_group_id = CRYPT_SIGN_ALG_OID_GROUP_ID;
inline constexpr auto crypt_oid_disable_search_ds_flag = CRYPT_OID_DISABLE_SEARCH_DS_FLAG;
inline constexpr auto crypt_oid_info_ecc_parameters_algorithm = CRYPT_OID_INFO_ECC_PARAMETERS_ALGORITHM;
inline constexpr auto error_invalid_data = ERROR_INVALID_DATA;
inline constexpr auto crypt_string_base64 = CRYPT_STRING_BASE64;
inline constexpr auto crypt_string_nocr = CRYPT_STRING_NOCR;
inline constexpr auto crypt_string_strict = CRYPT_STRING_STRICT;
inline constexpr auto pkcs_7_asn_encoding = PKCS_7_ASN_ENCODING;
inline constexpr auto pkcs_rsa_ssa_pss_trailer_field_bc = PKCS_RSA_SSA_PSS_TRAILER_FIELD_BC;
inline constexpr auto x509_asn_encoding = X509_ASN_ENCODING;

inline const auto cng_rsa_private_key_blob = CNG_RSA_PRIVATE_KEY_BLOB;
inline const auto pkcs_content_info = PKCS_CONTENT_INFO;
inline const auto pkcs_content_info_sequence_of_any = PKCS_CONTENT_INFO_SEQUENCE_OF_ANY;
inline const auto pkcs_encrypted_private_key_info = PKCS_ENCRYPTED_PRIVATE_KEY_INFO;
inline const auto pkcs_private_key_info = PKCS_PRIVATE_KEY_INFO;
inline const auto pkcs_rsaes_oaep_parameters = PKCS_RSAES_OAEP_PARAMETERS;
inline const auto pkcs_rsa_ssa_pss_parameters = PKCS_RSA_SSA_PSS_PARAMETERS;
inline const auto x509_algorithm_identifier = X509_ALGORITHM_IDENTIFIER;
inline const auto x509_alternate_name = X509_ALTERNATE_NAME;
inline const auto x509_authority_key_id2 = X509_AUTHORITY_KEY_ID2;
inline const auto x509_basic_constraints2 = X509_BASIC_CONSTRAINTS2;
inline const auto x509_cert = X509_CERT;
inline const auto x509_cert_to_be_signed = X509_CERT_TO_BE_SIGNED;
inline const auto x509_cert_crl_to_be_signed = X509_CERT_CRL_TO_BE_SIGNED;
inline const auto x509_enumerated = X509_ENUMERATED;
inline const auto x509_ecc_private_key = X509_ECC_PRIVATE_KEY;
inline const auto x509_ecc_signature = X509_ECC_SIGNATURE;
inline const auto x509_enhanced_key_usage = X509_ENHANCED_KEY_USAGE;
inline const auto x509_integer = X509_INTEGER;
inline const auto x509_multi_byte_uint = X509_MULTI_BYTE_UINT;
inline const auto x509_key_usage = X509_KEY_USAGE;
inline const auto x509_object_identifier = X509_OBJECT_IDENTIFIER;
inline const auto x509_octet_string = X509_OCTET_STRING;
inline const auto x509_public_key_info = X509_PUBLIC_KEY_INFO;
inline const auto x509_sequence_of_any = X509_SEQUENCE_OF_ANY;
inline const auto x509_unicode_name = X509_UNICODE_NAME;

inline constexpr char oid_country_name[] = szOID_COUNTRY_NAME;
inline constexpr char oid_crl_number[] = szOID_CRL_NUMBER;
inline constexpr char oid_crl_reason_code[] = szOID_CRL_REASON_CODE;
inline constexpr char oid_authority_key_identifier2[] = szOID_AUTHORITY_KEY_IDENTIFIER2;
inline constexpr char oid_ecc_curve_p256[] = szOID_ECC_CURVE_P256;
inline constexpr char oid_ecc_public_key[] = szOID_ECC_PUBLIC_KEY;
inline constexpr char oid_ecdsa_sha256[] = szOID_ECDSA_SHA256;
inline constexpr char oid_aes256_cbc[] = szOID_NIST_AES256_CBC;
inline constexpr char oid_sha256[] = szOID_NIST_sha256;
inline constexpr char oid_hmac_sha256[] = PKCS12_PBKDF2_ID_HMAC_SHA256;
inline constexpr char oid_pbes2[] = szOID_PKCS_5_PBES2;
inline constexpr char oid_pbkdf2[] = szOID_PKCS_5_PBKDF2;
inline constexpr char oid_oaep[] = szOID_RSAES_OAEP;
inline constexpr char oid_mgf1[] = szOID_RSA_MGF1;
inline constexpr char oid_rsa[] = szOID_RSA_RSA;
inline constexpr char oid_rsa_sha256[] = szOID_RSA_SHA256RSA;
inline constexpr char oid_pss[] = szOID_RSA_SSA_PSS;
inline constexpr char oid_data[] = szOID_RSA_data;
inline constexpr char oid_signed_data[] = szOID_RSA_signedData;

inline constexpr auto cert_alt_name_directory_name = CERT_ALT_NAME_DIRECTORY_NAME;
inline constexpr auto cert_alt_name_dns_name = CERT_ALT_NAME_DNS_NAME;
inline constexpr auto cert_alt_name_ip_address = CERT_ALT_NAME_IP_ADDRESS;
inline constexpr auto cert_alt_name_rfc822_name = CERT_ALT_NAME_RFC822_NAME;
inline constexpr auto cert_alt_name_url = CERT_ALT_NAME_URL;
inline constexpr auto cert_find_existing = CERT_FIND_EXISTING;
inline constexpr auto cert_first_user_prop_id = CERT_FIRST_USER_PROP_ID;
inline constexpr auto cert_hcryptprov_or_ncrypt_key_handle_prop_id = CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID;
inline constexpr auto cert_key_context_prop_id = CERT_KEY_CONTEXT_PROP_ID;
inline constexpr auto cert_key_prov_handle_prop_id = CERT_KEY_PROV_HANDLE_PROP_ID;
inline constexpr auto cert_key_prov_info_prop_id = CERT_KEY_PROV_INFO_PROP_ID;
inline constexpr auto crypt_machine_keyset = CRYPT_MACHINE_KEYSET;
inline constexpr auto cert_key_spec_prop_id = CERT_KEY_SPEC_PROP_ID;
inline constexpr auto cert_name_attr_type = CERT_NAME_ATTR_TYPE;
inline constexpr auto cert_name_issuer_flag = CERT_NAME_ISSUER_FLAG;
inline constexpr auto cert_ncrypt_key_handle_prop_id = CERT_NCRYPT_KEY_HANDLE_PROP_ID;
inline constexpr auto cert_rdn_printable_string = CERT_RDN_PRINTABLE_STRING;
inline constexpr auto cert_rdn_utf8_string = CERT_RDN_UTF8_STRING;
inline constexpr auto cert_store_add_always = CERT_STORE_ADD_ALWAYS;
inline constexpr auto cert_store_add_new = CERT_STORE_ADD_NEW;
inline constexpr auto cert_store_ctrl_auto_resync = CERT_STORE_CTRL_AUTO_RESYNC;
inline constexpr auto cert_store_defer_close_until_last_free_flag = CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG;
inline constexpr auto cert_store_enum_archived_flag = CERT_STORE_ENUM_ARCHIVED_FLAG;
inline constexpr auto cert_store_open_existing_flag = CERT_STORE_OPEN_EXISTING_FLAG;
inline const auto cert_store_prov_memory = CERT_STORE_PROV_MEMORY;
inline const auto cert_store_prov_system_w = CERT_STORE_PROV_SYSTEM_W;
inline constexpr auto cert_store_readonly_flag = CERT_STORE_READONLY_FLAG;
inline constexpr auto cert_store_save_as_pkcs7 = CERT_STORE_SAVE_AS_PKCS7;
inline constexpr auto cert_store_save_to_memory = CERT_STORE_SAVE_TO_MEMORY;
inline constexpr auto cert_system_store_current_user = CERT_SYSTEM_STORE_CURRENT_USER;
inline constexpr auto cert_system_store_local_machine = CERT_SYSTEM_STORE_LOCAL_MACHINE;
inline constexpr auto cert_v1 = CERT_V1;
inline constexpr auto cert_v3 = CERT_V3;
inline constexpr auto crl_v2 = CRL_V2;

inline constexpr auto cert_id_issuer_serial_number = CERT_ID_ISSUER_SERIAL_NUMBER;
inline constexpr auto cert_id_key_identifier = CERT_ID_KEY_IDENTIFIER;
inline constexpr auto cmsg_content_param = CMSG_CONTENT_PARAM;
inline constexpr auto cmsg_enveloped = CMSG_ENVELOPED;
inline constexpr auto cmsg_key_trans_recipient = CMSG_KEY_TRANS_RECIPIENT;

#endif

}
