export module ssc.x509.backend:types;
import std;
export import ssc.x509;

export namespace ssc::x509::detail {

// Match the global forward declarations in the public header.
extern "C++" {

struct backend;

struct certificate_impl {
    certificate_impl(provider_context ctx, certificate_limits limits, const backend& api)
        : context(ctx), limits(limits), api(api) {}
    virtual ~certificate_impl() = default;

    virtual byte_view encoded() const noexcept = 0;
    virtual result<bytes> legacy_sha1_thumbprint() const = 0;
    virtual unsigned version() const noexcept = 0;
    virtual result<std::string> signature_algorithm() const = 0;
    virtual result<std::string> key_algorithm() const = 0;
    virtual result<unsigned> key_size() const = 0;
    virtual bool has_native_key() const noexcept { return false; }
    virtual result<crypto::private_key> acquire_native_key(crypto::signature_scheme, unsigned, byte_view) const
    {
        return std::unexpected(error{errc::not_supported, "acquire native key"});
    }
    virtual result<crypto::private_key> acquire_rsa_decryption_key(unsigned, byte_view) const
    {
        return std::unexpected(error{errc::not_supported, "acquire native decryption key"});
    }
    virtual result<byte_view> encoded_name(bool for_issuer) const = 0;
    virtual result<bool> matches_name(bool for_issuer, byte_view candidate) const = 0;
    virtual result<chain_status_flags> unknown_revocation_flags() const = 0;
    virtual result<distinguished_name> subject() const = 0;
    virtual result<distinguished_name> issuer() const = 0;
    virtual result<std::string> attribute(const char* oid, bool for_issuer) const = 0;
    // Empty when there is no single, unambiguous CN usable for hostname matching.
    virtual result<std::string> hostname_common_name() const = 0;
    static result<bool> check_hostname_cn(unsigned tag, std::string_view text);
    virtual result<bytes> serial_number() const = 0;
    virtual result<std::chrono::sys_seconds> not_before() const = 0;
    virtual result<std::chrono::sys_seconds> not_after() const = 0;
    virtual result<std::vector<extension>> extensions() const = 0;
    virtual result<std::optional<extension>> find_extension(const std::string& oid) const = 0;

    static result<distinguished_name> make_name(byte_view encoded, std::vector<relative_distinguished_name> rdns);

    provider_context context;
    certificate_limits limits;
    const backend& api;
};

using certificate_ptr = std::shared_ptr<const certificate_impl>;

struct crl_fields {
    std::vector<revoked_certificate> entries;
    bool has_next_update = false;
    bool predates_filetime = false;
    std::size_t signature_size = 0;
};

struct crl_impl {
    explicit crl_impl(provider_context ctx) : context(ctx) {}
    virtual ~crl_impl() = default;
    virtual result<bool> verify_signature(const certificate& issuer) const = 0;
    result<void> read_extensions(std::span<const extension> extensions, revoked_certificate* entry = nullptr);

    provider_context context;
    bytes encoded;
    distinguished_name issuer;
    std::optional<authority_key_identifier> authority;
    std::optional<bytes> number;
    std::chrono::sys_seconds this_update;
    std::optional<std::chrono::sys_seconds> next_update;
    std::vector<revoked_certificate> entries;
};

using crl_ptr = std::shared_ptr<const crl_impl>;

struct store_impl {
    explicit store_impl(provider_context ctx) : context(ctx) {}
    virtual ~store_impl() = default;

    virtual result<void> add(const certificate& cert) = 0;
    virtual result<void> import_identity(const certificate&, std::optional<std::string_view> = std::nullopt)
    {
        return std::unexpected(error{errc::not_supported, "certificate_store::import_identity"});
    }
    virtual result<void> remove(const certificate& cert) = 0;
    virtual result<void> copy_to(std::vector<certificate>& entries) const = 0;

    provider_context context;

    static certificate_store wrap_store(std::unique_ptr<store_impl> store)
    {
        return certificate_store(std::move(store));
    }

protected:
    static certificate wrap(certificate_ptr impl) { return certificate(std::move(impl)); }
};

using store_ptr = std::unique_ptr<store_impl>;

using subject_fields = std::vector<std::pair<std::string, std::string>>;

struct issuance {
    byte_view subject;
    const crypto::private_key& signer;
    crypto::signature_scheme scheme;
    std::chrono::sys_seconds not_before;
    std::chrono::sys_seconds not_after;
    std::uint64_t serial;
    std::span<const std::pair<request_extension, bool>> extensions;
};

struct crl_issuance {
    const certificate& issuer;
    const crypto::private_key& signer;
    crypto::signature_scheme scheme;
    byte_view key_identifier;
    byte_view number;
    std::chrono::sys_seconds this_update;
    std::chrono::sys_seconds next_update;
    std::span<const revoked_certificate> entries;
};

struct backend {
    struct parsed_host {
        std::array<std::byte, 16> address{};
        std::size_t size = 0; // Zero for a DNS name.
        std::uint32_t scope = 0;
    };
    static result<parsed_host> parse_host(std::string_view hostname);
    static result<parsed_host> normalize_tls_host(std::string_view& hostname);
    static result<std::chrono::sys_seconds> check_chain_policy(const chain_policy& policy, provider selected,
        certificate_collection_limits* remaining = nullptr);
    static const certificate_impl& native(const certificate& cert) { return *cert.impl_; }
    static const crl_impl* native(const certificate_revocation_list& crl) { return crl.impl_.get(); }
    static certificate public_copy(const certificate& cert) { return certificate(cert.impl_); }
    static result<void> check_chain_store(const certificate_collection& store, provider selected,
        certificate_collection_limits& remaining);
    static result<chain_result> finish_chain(result<chain_result> evaluated, const chain_policy& policy,
        std::chrono::sys_seconds time);

    result<bytes> (*encode_pkcs7)(std::span<const certificate>);
    result<void> (*verify_pkcs12_mac)(byte_view, std::string_view);
    result<secure_buffer> (*export_pkcs12)(const certificate&, const crypto::private_key&,
        std::span<const certificate>, std::string_view);
    result<certificate_ptr> (*load)(provider_context, certificate_limits, byte_view, bytes*);
    result<distinguished_name> (*name)(byte_view);
    result<void> (*constraints)(byte_view, basic_constraints&);
    result<void> (*usage)(byte_view, key_usage&);
    result<void> (*purposes)(byte_view, enhanced_key_usage&);
    result<void> (*alt_names)(byte_view, subject_alternative_name&);
    result<void> (*subject_id)(byte_view, subject_key_identifier&);
    result<void> (*authority_id)(byte_view, authority_key_identifier&);
    bool (*valid_utf8)(std::string_view text);
    result<bytes> (*encode_subject)(const subject_fields&);
    result<bytes> (*self_sign)(const issuance&);
    result<bytes> (*sign_crl)(const crl_issuance&);
    result<chain_result> (*build_chain)(const certificate&, const chain_policy&, std::chrono::sys_seconds);
    result<crl_ptr> (*load_crl)(provider_context, byte_view, crl_fields);
    result<store_ptr> (*open_memory)(provider_context);
    result<store_ptr> (*open_system)(provider_context, store_name, store_location, open_mode) = nullptr;
};

}

extern const backend openssl_backend;
extern const backend crypt32_backend;

inline bytes copy_bytes(const unsigned char* data, std::size_t count)
{
    auto view = std::as_bytes(std::span(data, count));
    return bytes(view.begin(), view.end());
}

inline result<void> check_ec_signing_usage(key_usage usage)
{
    constexpr auto signing = key_usage_flags::digital_signature | key_usage_flags::non_repudiation |
        key_usage_flags::key_cert_sign | key_usage_flags::crl_sign;
    if (usage.has(key_usage_flags::key_agreement) && (usage.flags & signing) == key_usage_flags::none) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "EC signing usage"});
    }
    return {};
}

inline result<void> check_ec_signing_usage(const certificate& cert)
{
    auto usage = cert.get_extension<key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage) return check_ec_signing_usage((*usage)->value);
    return {};
}

inline result<void> read_usage(const unsigned char* data, std::size_t size, key_usage& value)
{
    if (size != 1 && size != 2) return std::unexpected(error{certificate_errc::invalid_extension, "key usage"});
    value.flags = static_cast<key_usage_flags>(data[0] | (size == 2 ? data[1] << 8 : 0));
    return {};
}

}
