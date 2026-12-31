export module ssc.crypto.keys;
import std;
import ssc.crypto;

export namespace ssc::crypto::detail {

inline constexpr char rsa_oid[] = "1.2.840.113549.1.1.1";
inline constexpr char ec_oid[] = "1.2.840.10045.2.1";
inline constexpr std::size_t max_key_name_bytes = 1024;

inline result<void> check_key_name(std::string_view name)
{
    if (name.size() > max_key_name_bytes) return std::unexpected(error{ssc::errc::limit_exceeded, "persisted key"});
    if (name.empty() || name.contains('\0')) return std::unexpected(error{ssc::errc::invalid_argument, "persisted key"});
    return {};
}

inline bool rsa_scheme(signature_scheme scheme)
{
    return scheme == signature_scheme::rsa_pss_sha256 || scheme == signature_scheme::rsa_pkcs1_sha256;
}

inline bool valid_scheme(signature_scheme scheme)
{
    return rsa_scheme(scheme) || scheme == signature_scheme::ecdsa_p256_sha256;
}

// These types complete forward declarations in the public header's global module.
extern "C++" {

struct public_key_impl {
    public_key_impl(provider_context ctx, std::string oid, byte_view spki)
        : context(ctx), algorithm(std::move(oid)), spki(spki) {}
    virtual ~public_key_impl() = default;
    virtual result<unsigned> key_size() const = 0;

    static public_key wrap(std::shared_ptr<const public_key_impl> impl)
    {
        return public_key(std::move(impl));
    }

    provider_context context;
    std::string algorithm;
    byte_view spki; // Backed by the native owner retained by the derived class.
};

struct private_key_impl;
using key_ptr = std::shared_ptr<const private_key_impl>;

struct private_key_impl {
    private_key_impl(provider_context ctx, signature_scheme scheme, unsigned bits, key_export_policy policy)
        : context(ctx), scheme(scheme), bits(bits), policy(policy) {}
    virtual ~private_key_impl() = default;
    virtual result<bytes> export_spki() const = 0;
    virtual result<secure_buffer> export_pkcs8() const = 0;
    virtual result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const = 0;
    virtual result<bytes> sign_hash(signature_scheme requested, byte_view digest) const = 0;
    virtual result<secure_buffer> unwrap_oaep_sha256(byte_view) const
    {
        return std::unexpected(error{ssc::errc::not_supported, "RSA-OAEP unwrap"});
    }
    virtual result<bool> matches(byte_view spki) const = 0;

    static key_ptr retain(const private_key& key) { return key.impl_; }
    static private_key wrap(const key_ptr& key) { return private_key(key); }
    static private_key wrap_persisted(const key_ptr& key)
    {
        private_key owner(key);
        owner.manages_storage_ = true;
        return owner;
    }

    result<void> check_scheme(signature_scheme requested, std::string_view operation) const
    {
        if (!valid_scheme(requested)) return std::unexpected(error{key_errc::invalid_signature_scheme, operation});
        if (rsa_scheme(requested) != rsa_scheme(scheme)) return std::unexpected(error{key_errc::incompatible_key, operation});
        return {};
    }

    provider_context context;
    signature_scheme scheme;
    unsigned bits;
    key_export_policy policy;
};

}

}
