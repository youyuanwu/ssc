module ssc.crypto.windows;
import std;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::crypto::detail {

static result<private_key> open_key(provider_context ctx, NCRYPT_HANDLE provider, LPCWSTR name, DWORD scope)
{
    ncrypt_handle key;
    auto status = NCryptOpenKey(provider, &key.value, name, 0, scope | NCRYPT_SILENT_FLAG);
    if (status == NTE_BAD_KEYSET || status == NTE_NOT_FOUND) {
        return std::unexpected(error{key_errc::key_not_found, "NCryptOpenKey", error_source::ncrypt,
            static_cast<DWORD>(status)});
    }
    if (status) return ncrypt_failure("NCryptOpenKey", status);

    auto usage = ncrypt_dword(key.value, NCRYPT_KEY_USAGE_PROPERTY, "NCryptGetProperty(Key Usage)");
    if (!usage) return std::unexpected(usage.error());
    if (!(*usage & NCRYPT_ALLOW_SIGNING_FLAG)) {
        return std::unexpected(error{key_errc::incompatible_key, "NCrypt signing usage"});
    }
    auto bits = ncrypt_dword(key.value, NCRYPT_PUBLIC_LENGTH_PROPERTY, "NCryptGetProperty(PublicKeyLength)");
    if (!bits && bits.error().source == error_source::ncrypt) {
        bits = ncrypt_dword(key.value, NCRYPT_LENGTH_PROPERTY, "NCryptGetProperty(Length)");
    }
    if (!bits) return std::unexpected(bits.error());
    wchar_t buffer[64]{};
    DWORD size = 0;
    status = NCryptGetProperty(key.value, NCRYPT_ALGORITHM_GROUP_PROPERTY, reinterpret_cast<PBYTE>(buffer),
        sizeof(buffer), &size, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptGetProperty(Algorithm Group)", status);
    if (!size || size > sizeof(buffer) || size % sizeof(wchar_t) || buffer[size / sizeof(wchar_t) - 1]) {
        return std::unexpected(error{ssc::errc::provider_failure, "NCrypt algorithm group"});
    }
    std::wstring_view group(buffer, size / sizeof(wchar_t) - 1);
    signature_scheme scheme;
    if (group == NCRYPT_RSA_ALGORITHM_GROUP) {
        if (!supported_rsa_bits(*bits)) return std::unexpected(error{key_errc::invalid_key_size, "NCrypt RSA"});
        scheme = signature_scheme::rsa_pss_sha256;
    } else if (group == NCRYPT_ECDSA_ALGORITHM_GROUP || group == NCRYPT_ECDH_ALGORITHM_GROUP) {
        if (*bits != 256) return std::unexpected(error{key_errc::unsupported_curve, "NCrypt P-256"});
        scheme = signature_scheme::ecdsa_p256_sha256;
    } else {
        return std::unexpected(error{key_errc::incompatible_key, "NCrypt algorithm"});
    }
    return adopt_ncrypt_key(ctx, scheme, *bits, key, false);
}

static result<private_key> create_key(provider_context ctx, NCRYPT_HANDLE provider, LPCWSTR name,
    DWORD scope, signature_scheme scheme, unsigned bits)
{
    ncrypt_handle key;
    const bool rsa = rsa_scheme(scheme);
    auto algorithm = rsa ? NCRYPT_RSA_ALGORITHM : NCRYPT_ECDSA_P256_ALGORITHM;
    auto status = NCryptCreatePersistedKey(provider, &key.value, algorithm, name, 0, scope);
    if (status == NTE_EXISTS) {
        return std::unexpected(error{key_errc::key_already_present, "NCryptCreatePersistedKey",
            error_source::ncrypt, static_cast<DWORD>(status)});
    }
    if (status) return ncrypt_failure("NCryptCreatePersistedKey", status);

    auto set = [&](LPCWSTR property, DWORD value) {
        return NCryptSetProperty(key.value, property, reinterpret_cast<PBYTE>(&value), sizeof(value),
            NCRYPT_PERSIST_FLAG | NCRYPT_SILENT_FLAG);
    };
    if (rsa) {
        status = set(NCRYPT_LENGTH_PROPERTY, bits);
        if (status) return ncrypt_failure("NCryptSetProperty(Length)", status);
    }
    status = set(NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_SIGNING_FLAG | (rsa ? NCRYPT_ALLOW_DECRYPT_FLAG : 0));
    if (status) return ncrypt_failure("NCryptSetProperty(Key Usage)", status);
    status = set(NCRYPT_EXPORT_POLICY_PROPERTY, 0);
    if (status) return ncrypt_failure("NCryptSetProperty(Export Policy)", status);
    return adopt_ncrypt_key(ctx, scheme, bits, key, true);
}

result<private_key> persisted_ncrypt_key(provider_context ctx, key_storage_location location,
    std::string_view name, std::optional<signature_scheme> create, unsigned bits)
{
    std::wstring wide(name.size(), L'\0');
    auto length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), static_cast<int>(name.size()),
        wide.data(), static_cast<int>(wide.size()));
    if (!length) {
        return std::unexpected(error{ssc::errc::invalid_argument, "NCrypt key name", error_source::win32, GetLastError()});
    }
    wide.resize(length);
    ncrypt_handle provider;
    auto status = NCryptOpenStorageProvider(&provider.value, MS_KEY_STORAGE_PROVIDER, 0);
    if (status) return ncrypt_failure("NCryptOpenStorageProvider", status);
    DWORD scope = location == key_storage_location::local_machine ? NCRYPT_MACHINE_KEY_FLAG : 0;
    if (create) return create_key(ctx, provider.value, wide.c_str(), scope, *create, bits);
    return open_key(ctx, provider.value, wide.c_str(), scope);
}

}
