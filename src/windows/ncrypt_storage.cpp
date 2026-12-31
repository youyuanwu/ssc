module ssc.crypto.windows;
import std;
import ssc.native.windows;

using namespace ssc::native::windows;

namespace ssc::crypto::detail {

static DWORD key_scope(key_storage_location location)
{
    return location == key_storage_location::local_machine ? NCRYPT_MACHINE_KEY_FLAG : 0;
}

static result<void> open_handle(NCRYPT_HANDLE provider, LPCWSTR name, DWORD scope, ncrypt_handle& key)
{
    auto status = NCryptOpenKey(provider, &key.value, name, 0, scope | NCRYPT_SILENT_FLAG);
    if (status == NTE_BAD_KEYSET || status == NTE_NOT_FOUND) {
        return std::unexpected(error{key_errc::key_not_found, "NCryptOpenKey", error_source::ncrypt,
            static_cast<DWORD>(status)});
    }
    if (status) return ncrypt_failure("NCryptOpenKey", status);
    return {};
}

enum class key_family { rsa, ec, other };

static result<key_family> read_key_family(NCRYPT_KEY_HANDLE key)
{
    wchar_t buffer[64]{};
    DWORD size = 0;
    auto status = NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, reinterpret_cast<PBYTE>(buffer),
        sizeof(buffer), &size, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptGetProperty(Algorithm Group)", status);
    if (!size || size > sizeof(buffer) || size % sizeof(wchar_t) || buffer[size / sizeof(wchar_t) - 1]) {
        return std::unexpected(error{ssc::errc::provider_failure, "NCrypt algorithm group"});
    }
    std::wstring_view group(buffer, size / sizeof(wchar_t) - 1);
    if (group == NCRYPT_RSA_ALGORITHM_GROUP) return key_family::rsa;
    if (group == NCRYPT_ECDSA_ALGORITHM_GROUP || group == NCRYPT_ECDH_ALGORITHM_GROUP) return key_family::ec;
    return key_family::other;
}

static result<private_key> open_key(provider_context ctx, NCRYPT_HANDLE provider, LPCWSTR name, DWORD scope)
{
    ncrypt_handle key;
    if (auto opened = open_handle(provider, name, scope, key); !opened) return std::unexpected(opened.error());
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
    auto family = read_key_family(key.value);
    if (!family) return std::unexpected(family.error());
    signature_scheme scheme;
    if (*family == key_family::rsa) {
        if (!supported_rsa_bits(*bits)) return std::unexpected(error{key_errc::invalid_key_size, "NCrypt RSA"});
        scheme = signature_scheme::rsa_pss_sha256;
    } else if (*family == key_family::ec) {
        if (*bits != 256) return std::unexpected(error{key_errc::unsupported_curve, "NCrypt P-256"});
        scheme = signature_scheme::ecdsa_p256_sha256;
    } else {
        return std::unexpected(error{key_errc::incompatible_key, "NCrypt algorithm"});
    }
    return adopt_ncrypt_key(ctx, scheme, *bits, key, false);
}

static result<void> prepare_key(NCRYPT_HANDLE provider, LPCWSTR name, DWORD scope,
    signature_scheme scheme, unsigned bits, ncrypt_handle& key)
{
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
    return {};
}

static result<void> open_provider_for_name(ncrypt_handle& provider, std::wstring_view name)
{
    auto status = NCryptOpenStorageProvider(&provider.value, MS_KEY_STORAGE_PROVIDER, 0);
    if (status) return ncrypt_failure("NCryptOpenStorageProvider", status);
    auto limit = ncrypt_dword(provider.value, NCRYPT_MAX_NAME_LENGTH_PROPERTY, "NCryptGetProperty(Max Name Length)");
    if (!limit) return std::unexpected(limit.error());
    // The Software KSP counts UTF-16 code units including the terminating NUL.
    if (name.size() >= *limit) return std::unexpected(error{ssc::errc::limit_exceeded, "NCrypt key name"});
    return {};
}

static result<std::wstring> wide_key_name(std::string_view name)
{
    std::wstring wide(name.size(), L'\0');
    auto length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name.data(), static_cast<int>(name.size()),
        wide.data(), static_cast<int>(wide.size()));
    if (!length) {
        return std::unexpected(error{ssc::errc::invalid_argument, "NCrypt key name", error_source::win32, GetLastError()});
    }
    wide.resize(length);
    return wide;
}

result<ncrypt_key_name> make_ncrypt_name(key_storage_location location, std::string_view name)
{
    if (auto valid = check_key_name(name); !valid) return std::unexpected(valid.error());
    auto wide = wide_key_name(name);
    if (!wide) return std::unexpected(wide.error());
    return ncrypt_key_name{std::move(*wide), location};
}

result<private_key> persisted_ncrypt_key(provider_context ctx, key_storage_location location,
    std::string_view name, std::optional<signature_scheme> create, unsigned bits)
{
    auto wide = wide_key_name(name);
    if (!wide) return std::unexpected(wide.error());
    ncrypt_handle provider;
    auto opened = open_provider_for_name(provider, *wide);
    if (!opened) return std::unexpected(opened.error());
    DWORD scope = key_scope(location);
    if (!create) return open_key(ctx, provider.value, wide->c_str(), scope);
    ncrypt_handle key;
    auto prepared = prepare_key(provider.value, wide->c_str(), scope, *create, bits, key);
    if (!prepared) return std::unexpected(prepared.error());
    return adopt_ncrypt_key(ctx, *create, bits, key, true);
}

result<void> import_persisted_ncrypt_key(const private_key& source, const ncrypt_key_name& destination,
    ncrypt_handle& imported)
{
    auto original = private_key_impl::retain(source);
    auto key = dynamic_cast<const cng_private_key*>(original.get());
    if (!key || key->policy != key_export_policy::exportable) {
        return std::unexpected(error{key_errc::key_not_exportable, "import persisted key"});
    }
    ncrypt_handle provider;
    if (auto opened = open_provider_for_name(provider, destination.name); !opened) return opened;
    auto prepared = prepare_key(provider.value, destination.name.c_str(), key_scope(destination.location),
        key->scheme, key->bits, imported);
    if (!prepared) return prepared;

    // Named PKCS#8 NCryptImportKey can replace an existing key even without the overwrite flag.
    // Import into the create-new handle instead. Never persist the blob as a custom property.
    auto type = rsa_scheme(key->scheme) ? BCRYPT_RSAPRIVATE_BLOB : BCRYPT_ECCPRIVATE_BLOB;
    auto blob = key->export_private_blob(type);
    if (!blob) return std::unexpected(blob.error());
    auto status = NCryptSetProperty(imported.value, type, reinterpret_cast<PBYTE>(blob->bytes().data()),
        static_cast<DWORD>(blob->bytes().size()), NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptSetProperty(private key blob)", status);
    return finalize_ncrypt_key(imported.value);
}

result<void> delete_ncrypt_handle(ncrypt_handle& key) noexcept
{
    auto status = NCryptDeleteKey(key.value, NCRYPT_SILENT_FLAG);
    if (status) return ncrypt_failure("NCryptDeleteKey", status);
    key.value = 0; // NCryptDeleteKey consumes its handle only on success.
    return {};
}

result<void> delete_ncrypt_key(const private_key& key)
{
    auto name = persisted_name(key);
    if (!name) return std::unexpected(name.error());
    ncrypt_handle provider, current;
    auto status = NCryptOpenStorageProvider(&provider.value, MS_KEY_STORAGE_PROVIDER, 0);
    if (status) return ncrypt_failure("NCryptOpenStorageProvider", status);
    auto opened = open_handle(provider.value, name->name.c_str(), key_scope(name->location), current);
    if (!opened) return std::unexpected(opened.error());

    auto original = private_key_impl::retain(key);
    auto family = read_key_family(current.value);
    if (!family) return std::unexpected(family.error());
    if (*family != (rsa_scheme(original->scheme) ? key_family::rsa : key_family::ec)) {
        return std::unexpected(error{key_errc::key_mismatch, "delete persisted key"});
    }
    auto spki = export_ncrypt_spki(current.value, original->scheme);
    if (!spki) return std::unexpected(spki.error());
    auto match = original->matches(*spki);
    if (!match) return std::unexpected(match.error());
    if (!*match) return std::unexpected(error{key_errc::key_mismatch, "delete persisted key"});

    // The KSP does not atomically compare and delete. Callers must coordinate name reuse.
    return delete_ncrypt_handle(current);
}

}
