#pragma once

#include <ssc/crypto.hpp>
#include <chrono>
#include <concepts>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace ssc::x509 {

enum class certificate_errc {
    invalid_encoding = 1,
    invalid_extension = 2,
    duplicate_extension = 3,
    pkcs12_integrity_failed,
    ambiguous_identity
};

enum class store_errc {
    not_found = 1,
    already_exists = 2,
    access_denied = 3,
    read_only = 4,
    store_not_found = 5,
    key_rollback_failed
};

[[nodiscard]] std::error_code make_error_code(certificate_errc code) noexcept;
[[nodiscard]] std::error_code make_error_code(store_errc code) noexcept;

}

template<> struct std::is_error_code_enum<ssc::x509::certificate_errc> : std::true_type {};
template<> struct std::is_error_code_enum<ssc::x509::store_errc> : std::true_type {};

namespace ssc::x509 {

namespace detail {
    struct backend;
    struct certificate_impl;
    struct crl_impl;
    struct store_impl;
    struct directory_store;
}

struct certificate_limits {
    std::size_t max_input_bytes = 2 * 1024 * 1024;
    std::size_t max_der_bytes = 1024 * 1024;
    std::size_t max_depth = 32;
    std::size_t max_elements = 16384;
};

struct certificate_collection_limits {
    std::size_t max_input_bytes = 64 * 1024 * 1024;
    std::size_t max_certificates = 4096;
    certificate_limits per_certificate;
};

struct pkcs12_loader_limits {
    std::size_t max_input_bytes = 16 * 1024 * 1024;
    std::size_t max_certificates = 200;
    std::size_t max_keys = 1;
    std::size_t max_attributes = 1024;
    std::size_t max_safes = 16;
    std::size_t max_depth = 32;
    std::size_t mac_iteration_limit = 300'000;
    std::size_t individual_kdf_iteration_limit = 300'000;
    std::size_t total_kdf_iteration_limit = 1'000'000;
    certificate_limits per_certificate;
};

struct name_attribute {
    std::string oid;
    bytes encoded_value;
    std::optional<std::string> text;
};

using relative_distinguished_name = std::vector<name_attribute>;

enum class name_type { simple_name, dns_name, email_name, url_name };

class distinguished_name {
public:
    [[nodiscard]] static result<distinguished_name> from_der(byte_view der);
    [[nodiscard]] std::string format() const;
    [[nodiscard]] byte_view encoded() const noexcept { return encoded_; }
    [[nodiscard]] const auto& rdns() const noexcept { return rdns_; }

private:
    friend struct detail::certificate_impl;
    bytes encoded_;
    std::vector<relative_distinguished_name> rdns_;
};

struct extension {
    std::string oid;
    bool critical;
    bytes value;
};

template<class T>
struct typed_extension {
    static constexpr std::string_view oid = T::oid;
    T value;
    bool critical;
    bytes raw_data;
};

struct basic_constraints {
    static constexpr std::string_view oid = "2.5.29.19";
    bool certificate_authority = false;
    std::optional<std::uint32_t> path_length;
};

enum class key_usage_flags : std::uint16_t {
    none = 0,
    digital_signature = 0x80,
    non_repudiation = 0x40,
    key_encipherment = 0x20,
    data_encipherment = 0x10,
    key_agreement = 0x08,
    key_cert_sign = 0x04,
    crl_sign = 0x02,
    encipher_only = 0x01,
    decipher_only = 0x8000
};

constexpr key_usage_flags operator|(key_usage_flags a, key_usage_flags b) noexcept
{
    return static_cast<key_usage_flags>(std::to_underlying(a) | std::to_underlying(b));
}

constexpr key_usage_flags operator&(key_usage_flags a, key_usage_flags b) noexcept
{
    return static_cast<key_usage_flags>(std::to_underlying(a) & std::to_underlying(b));
}

struct key_usage {
    static constexpr std::string_view oid = "2.5.29.15";
    key_usage_flags flags = key_usage_flags::none;
    [[nodiscard]] bool has(key_usage_flags mask) const noexcept { return (flags & mask) == mask; }
};

struct enhanced_key_usage {
    static constexpr std::string_view oid = "2.5.29.37";
    static constexpr char server_auth[] = "1.3.6.1.5.5.7.3.1";
    static constexpr char client_auth[] = "1.3.6.1.5.5.7.3.2";
    static constexpr char any[] = "2.5.29.37.0";
    std::vector<std::string> purposes;
};

struct subject_alternative_name {
    static constexpr std::string_view oid = "2.5.29.17";
    std::vector<std::string> dns_names;
    std::vector<bytes> ip_addresses;
    std::vector<std::string> uris;
    std::vector<std::string> emails;
    std::vector<bytes> other_names;
};

struct subject_key_identifier {
    static constexpr std::string_view oid = "2.5.29.14";
    bytes key_identifier;
};

struct authority_key_identifier {
    static constexpr std::string_view oid = "2.5.29.35";
    std::optional<bytes> key_identifier;
    std::optional<distinguished_name> named_issuer;
    std::optional<bytes> raw_issuer;
    std::optional<bytes> serial_number;
};

class authority_information_access {
public:
    static constexpr std::string_view oid = "1.3.6.1.5.5.7.1.1";
    static constexpr std::string_view ocsp = "1.3.6.1.5.5.7.48.1";
    static constexpr std::string_view ca_issuers = "1.3.6.1.5.5.7.48.2";

    authority_information_access() = default;
    authority_information_access(std::vector<std::string> ocsp_uris, std::vector<std::string> ca_issuers_uris);
    [[nodiscard]] std::vector<std::string> enumerate_uris(std::string_view method_oid) const;
    [[nodiscard]] auto enumerate_ocsp_uris() const { return enumerate_uris(ocsp); }
    [[nodiscard]] auto enumerate_ca_issuers_uris() const { return enumerate_uris(ca_issuers); }
    [[nodiscard]] const auto& uri_entries() const & noexcept { return entries_; }
    const auto& uri_entries() const && = delete;

private:
    friend class extension_collection;
    std::vector<std::pair<std::string, std::string>> entries_;
};

struct crl_distribution_points {
    static constexpr std::string_view oid = "2.5.29.31";
    std::vector<std::string> uris;
};

class extension_collection {
public:
    [[nodiscard]] auto begin() const noexcept { return entries_.begin(); }
    [[nodiscard]] auto end() const noexcept { return entries_.end(); }
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] result<std::optional<extension>> find(std::string_view oid) const;

    template<class T>
    [[nodiscard]] result<std::optional<typed_extension<T>>> get() const
    {
        return decoder_.get<T>(find(T::oid));
    }

private:
    friend class certificate;
    friend class certificate_request;
    friend class chain;
    friend struct detail::backend;
    friend struct detail::crl_impl;
    static bool valid_oid(std::string_view oid);
    static result<void> check_purpose_oids(std::span<const std::string> purposes);
    struct decoder {
        certificate_limits limits;
        const detail::backend* backend = nullptr;
        bool for_hostname = false;

        template<class T>
        result<std::optional<typed_extension<T>>> get(result<std::optional<extension>> found) const
        {
            if (!found) return std::unexpected(found.error());
            if (!*found) return std::optional<typed_extension<T>>{};
            auto& entry = **found;
            auto status = check_value(entry.value);
            T value{};
            if (status) status = decode(entry.value, value);
            if (!status) {
                auto& failure = status.error();
                if (failure.code == certificate_errc::invalid_encoding) failure.code = certificate_errc::invalid_extension;
                return std::unexpected(failure);
            }
            return typed_extension<T>{std::move(value), entry.critical, std::move(entry.value)};
        }

        result<void> check_value(byte_view der) const;
        result<void> decode(byte_view der, basic_constraints& value) const;
        result<void> decode(byte_view der, key_usage& value) const;
        result<void> decode(byte_view der, enhanced_key_usage& value) const;
        result<void> decode(byte_view der, subject_alternative_name& value) const;
        result<void> decode(byte_view der, subject_key_identifier& value) const;
        result<void> decode(byte_view der, authority_key_identifier& value) const;
        result<void> decode(byte_view der, authority_information_access& value) const;
        result<void> decode(byte_view der, crl_distribution_points& value) const;
    } decoder_;
    std::vector<extension> entries_;
};

class certificate {
public:
    [[nodiscard]] provider selected_provider() const noexcept;
    [[nodiscard]] unsigned version() const noexcept;
    [[nodiscard]] result<std::string> signature_algorithm() const;
    [[nodiscard]] result<crypto::public_key> public_key() const;
    [[nodiscard]] bool has_private_key() const noexcept;
    [[nodiscard]] result<crypto::private_key> get_private_key() const;
    [[nodiscard]] result<certificate> copy_with_private_key(const crypto::private_key& key) const;
    [[nodiscard]] result<std::string> subject() const;
    [[nodiscard]] result<std::string> issuer() const;
    [[nodiscard]] result<distinguished_name> subject_name() const;
    [[nodiscard]] result<distinguished_name> issuer_name() const;
    [[nodiscard]] result<std::string> get_name_info(name_type type, bool for_issuer = false) const;
    [[nodiscard]] result<bool> matches_hostname(std::string_view hostname,
        bool allow_wildcards = true, bool allow_common_name = true) const;
    [[nodiscard]] result<std::string> serial_number() const;
    [[nodiscard]] result<bytes> serial_number_bytes() const;
    [[nodiscard]] result<bytes> normalized_serial_number() const;
    [[nodiscard]] result<std::chrono::sys_seconds> not_before() const;
    [[nodiscard]] result<std::chrono::sys_seconds> not_after() const;
    [[nodiscard]] result<extension_collection> extensions() const;
    [[nodiscard]] result<std::optional<extension>> find_extension(std::string_view oid) const;
    template<class T>
    [[nodiscard]] result<std::optional<typed_extension<T>>> get_extension() const
    {
        return decoder().get<T>(find_extension(T::oid));
    }
    [[nodiscard]] result<crypto::digest> fingerprint(crypto::hash_algorithm algorithm) const;
    [[nodiscard]] result<std::string> fingerprint_hex(crypto::hash_algorithm algorithm) const;
    [[nodiscard]] result<bytes> legacy_sha1_thumbprint() const;
    [[nodiscard]] std::optional<std::filesystem::path> source_path() const;
    [[nodiscard]] byte_view raw_data() const & noexcept;
    byte_view raw_data() const && = delete;
    [[nodiscard]] bytes export_der() const;
    [[nodiscard]] result<std::string> export_pem() const;
    [[nodiscard]] result<secure_buffer> export_pkcs12(std::string_view password) const;
    // Create a new private file. Existing destinations are never replaced.
    [[nodiscard]] result<void> export_pkcs12_file(const std::filesystem::path& path, std::string_view password) const;
    [[nodiscard]] result<void> export_encrypted_pem_file(const std::filesystem::path& path,
        byte_view password, int iterations) const;

private:
    friend class certificate_loader;
    friend class certificate_revocation_list;
    friend class certificate_revocation_list_builder;
    friend class certificate_collection;
    friend class chain;
    friend class certificate_store;
    friend struct detail::backend;
    friend struct detail::store_impl;
    friend struct detail::directory_store;
    result<void> check_provider(provider choice) const;
    extension_collection::decoder decoder() const noexcept;
    explicit certificate(std::shared_ptr<const detail::certificate_impl> impl) : impl_(std::move(impl)) {}
    std::shared_ptr<const detail::certificate_impl> impl_;
    std::shared_ptr<const crypto::detail::private_key_impl> key_;
    std::shared_ptr<const std::filesystem::path> source_path_;
};

using request_extension = std::variant<basic_constraints, key_usage, enhanced_key_usage,
    subject_alternative_name, subject_key_identifier, authority_information_access, crl_distribution_points>;

class certificate_request {
public:
    [[nodiscard]] static result<certificate_request> create(std::string_view subject,
        const crypto::private_key& signer, crypto::signature_scheme scheme);
    [[nodiscard]] static result<certificate_request> create(const distinguished_name& subject,
        const crypto::private_key& signer, crypto::signature_scheme scheme);
    [[nodiscard]] result<void> add_extension(request_extension value, bool critical);
    [[nodiscard]] result<certificate> create_self_signed(std::chrono::sys_seconds not_before,
        std::chrono::sys_seconds not_after) const;

private:
    certificate_request(bytes subject, std::shared_ptr<const crypto::detail::private_key_impl> signer,
        crypto::signature_scheme scheme)
        : subject_(std::move(subject)), signer_(std::move(signer)), scheme_(scheme) {}
    bytes subject_;
    std::shared_ptr<const crypto::detail::private_key_impl> signer_;
    crypto::signature_scheme scheme_;
    std::vector<std::pair<request_extension, bool>> extensions_;
};

class certificate_collection;

class certificate_loader {
public:
    [[nodiscard]] static result<certificate> load(byte_view input, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load(const provider_context& ctx, byte_view input,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_file(const std::filesystem::path& path,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_file(const provider_context& ctx,
        const std::filesystem::path& path, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_pem_file(const std::filesystem::path& cert_path,
        const std::optional<std::filesystem::path>& key_path = std::nullopt, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_pem_file(const provider_context& ctx,
        const std::filesystem::path& cert_path, const std::optional<std::filesystem::path>& key_path = std::nullopt,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_encrypted_pem_file(const std::filesystem::path& cert_path,
        byte_view password, const std::optional<std::filesystem::path>& key_path = std::nullopt,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_encrypted_pem_file(const provider_context& ctx,
        const std::filesystem::path& cert_path, byte_view password,
        const std::optional<std::filesystem::path>& key_path = std::nullopt, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_pem(std::string_view cert_pem, std::string_view key_pem,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_pem(const provider_context& ctx, std::string_view cert_pem,
        std::string_view key_pem, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_combined_pem(std::string_view pem, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_combined_pem(const provider_context& ctx, std::string_view pem,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_encrypted_pem(std::string_view cert_pem, std::string_view key_pem,
        byte_view password, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_encrypted_pem(const provider_context& ctx, std::string_view cert_pem,
        std::string_view key_pem, byte_view password, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_combined_encrypted_pem(std::string_view pem, byte_view password,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_combined_encrypted_pem(const provider_context& ctx,
        std::string_view pem, byte_view password, certificate_limits limits = {});
    [[nodiscard]] static result<certificate_collection> load_pem_bundle(byte_view input,
        certificate_collection_limits limits = {});
    [[nodiscard]] static result<certificate_collection> load_pem_bundle(const provider_context& ctx,
        byte_view input, certificate_collection_limits limits = {});
    [[nodiscard]] static result<certificate_collection> load_pkcs7(byte_view input,
        certificate_collection_limits limits = {});
    [[nodiscard]] static result<certificate_collection> load_pkcs7(const provider_context& ctx,
        byte_view input, certificate_collection_limits limits = {});
    // Explicit UTF-8 password, including the empty string. Never persists keys.
    [[nodiscard]] static result<certificate_collection> load_pkcs12(byte_view input, std::string_view password,
        pkcs12_loader_limits limits = {}, crypto::key_export_policy policy = crypto::key_export_policy::non_exportable);
    [[nodiscard]] static result<certificate_collection> load_pkcs12(const provider_context& ctx,
        byte_view input, std::string_view password, pkcs12_loader_limits limits = {},
        crypto::key_export_policy policy = crypto::key_export_policy::non_exportable);
    [[nodiscard]] static result<certificate_collection> load_pkcs12_file(const std::filesystem::path& path,
        std::string_view password, pkcs12_loader_limits limits = {},
        crypto::key_export_policy policy = crypto::key_export_policy::non_exportable);
    [[nodiscard]] static result<certificate_collection> load_pkcs12_file(const provider_context& ctx,
        const std::filesystem::path& path, std::string_view password, pkcs12_loader_limits limits = {},
        crypto::key_export_policy policy = crypto::key_export_policy::non_exportable);

private:
    friend struct detail::directory_store;
    static result<certificate> load_identity_file(const provider_context& ctx, const std::filesystem::path& cert_path,
        const std::optional<std::filesystem::path>& key_path, std::optional<byte_view> password, certificate_limits limits);
    static result<certificate_collection> load_pem_bundle(const provider_context& ctx,
        byte_view input, certificate_collection_limits limits, std::size_t remaining_der);
    static result<certificate> load_der(const provider_context& ctx, byte_view input,
        certificate_limits limits, bytes* storage = nullptr);
};

enum class revocation_reason {
    unspecified = 0,
    key_compromise = 1,
    ca_compromise = 2,
    affiliation_changed = 3,
    superseded = 4,
    cessation_of_operation = 5,
    certificate_hold = 6,
    remove_from_crl = 8,
    privilege_withdrawn = 9,
    aa_compromise = 10,
    weak_algorithm_or_key = 11
};

struct revoked_certificate {
    bytes serial_number;
    std::chrono::sys_seconds revocation_time;
    std::optional<revocation_reason> reason;
};

struct crl_limits {
    std::size_t max_input_bytes = 16 * 1024 * 1024;
    std::size_t max_der_bytes = 8 * 1024 * 1024;
    std::size_t max_entries = 100'000;
};

class certificate_revocation_list {
public:
    [[nodiscard]] static result<certificate_revocation_list> load(byte_view input, crl_limits limits = {});
    [[nodiscard]] static result<certificate_revocation_list> load(const provider_context& ctx, byte_view input,
        crl_limits limits = {});
    [[nodiscard]] static result<certificate_revocation_list> load_file(const std::filesystem::path& path,
        crl_limits limits = {});
    [[nodiscard]] static result<certificate_revocation_list> load_file(const provider_context& ctx,
        const std::filesystem::path& path, crl_limits limits = {});

    [[nodiscard]] provider selected_provider() const noexcept;
    [[nodiscard]] std::string issuer() const;
    [[nodiscard]] const distinguished_name& issuer_name() const & noexcept;
    const distinguished_name& issuer_name() const && = delete;
    [[nodiscard]] std::optional<x509::authority_key_identifier> authority_key_identifier() const;
    [[nodiscard]] std::optional<bytes> number() const;
    [[nodiscard]] std::chrono::sys_seconds this_update() const noexcept;
    [[nodiscard]] std::optional<std::chrono::sys_seconds> next_update() const noexcept;
    [[nodiscard]] std::span<const revoked_certificate> entries() const & noexcept;
    std::span<const revoked_certificate> entries() const && = delete;
    [[nodiscard]] std::optional<revoked_certificate> find(byte_view serial_number) const;
    // Signature only. Does not establish issuer trust, coverage, freshness or revocation status.
    [[nodiscard]] result<bool> verify_signature(const certificate& issuer) const;
    [[nodiscard]] bytes export_der() const;
    [[nodiscard]] result<std::string> export_pem() const;

private:
    friend struct detail::backend;
    explicit certificate_revocation_list(std::shared_ptr<const detail::crl_impl> impl) : impl_(std::move(impl)) {}
    std::shared_ptr<const detail::crl_impl> impl_;
};

class certificate_revocation_list_builder {
public:
    certificate_revocation_list_builder() = default;
    certificate_revocation_list_builder(const certificate_revocation_list_builder&) = default;
    certificate_revocation_list_builder& operator=(const certificate_revocation_list_builder&) = default;
    certificate_revocation_list_builder(certificate_revocation_list_builder&& other) noexcept;
    certificate_revocation_list_builder& operator=(certificate_revocation_list_builder&& other) noexcept;

    [[nodiscard]] result<void> add_entry(const certificate& cert,
        std::optional<std::chrono::sys_seconds> revocation_time = {}, std::optional<revocation_reason> reason = {});
    [[nodiscard]] result<void> add_entry(byte_view serial_number,
        std::optional<std::chrono::sys_seconds> revocation_time = {}, std::optional<revocation_reason> reason = {});
    [[nodiscard]] bool remove_entry(byte_view serial_number);

    // CRL numbers are unsigned big-endian magnitudes, unlike signed entry serials.
    [[nodiscard]] result<certificate_revocation_list> build(const certificate& issuer, byte_view crl_number,
        std::chrono::sys_seconds next_update, crypto::signature_scheme scheme,
        std::optional<std::chrono::sys_seconds> this_update = {}) const;
    [[nodiscard]] result<certificate_revocation_list> build(const certificate& issuer, std::uint64_t crl_number,
        std::chrono::sys_seconds next_update, crypto::signature_scheme scheme,
        std::optional<std::chrono::sys_seconds> this_update = {}) const;
    [[nodiscard]] result<certificate_revocation_list> build(const certificate& issuer, std::signed_integral auto crl_number,
        std::chrono::sys_seconds next_update, crypto::signature_scheme scheme,
        std::optional<std::chrono::sys_seconds> this_update = {}) const
    {
        if (crl_number < 0) return std::unexpected(error{errc::invalid_argument, "CRL number"});
        return build(issuer, static_cast<std::uint64_t>(crl_number), next_update, scheme, this_update);
    }

private:
    std::vector<revoked_certificate> entries_;
    std::size_t serial_bytes_ = 0;
};

struct by_fingerprint { crypto::digest id; };
struct by_subject { distinguished_name name; };
struct by_issuer { distinguished_name name; };
struct by_common_name { std::string name; };
struct by_dns_san { std::string name; };
struct by_serial_number { bytes number; };
struct valid_at { std::chrono::sys_seconds time; };

class certificate_collection {
public:
    certificate_collection();
    explicit certificate_collection(const provider_context& ctx) : context_(ctx) {}

    [[nodiscard]] provider selected_provider() const noexcept { return context_.selected_provider(); }
    [[nodiscard]] auto begin() const noexcept { return entries_.begin(); }
    [[nodiscard]] auto end() const noexcept { return entries_.end(); }
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }
    [[nodiscard]] const certificate& at(std::size_t index) const & { return entries_.at(index); }
    const certificate& at(std::size_t) const && = delete;

    [[nodiscard]] result<std::size_t> add(const certificate& cert);
    [[nodiscard]] result<void> add_range(std::span<const certificate> certs);
    [[nodiscard]] result<bool> contains(const certificate& cert) const;
    [[nodiscard]] result<void> remove(const certificate& cert);
    [[nodiscard]] result<void> remove_range(std::span<const certificate> certs);
    void clear() noexcept { entries_.clear(); }

    [[nodiscard]] result<void> import_from_pem(std::string_view text, certificate_collection_limits limits = {});
    [[nodiscard]] result<std::string> export_certificate_pems() const;
    [[nodiscard]] result<bytes> export_pkcs7() const;
    [[nodiscard]] result<std::string> export_pkcs7_pem() const;
    [[nodiscard]] result<secure_buffer> export_pkcs12(std::string_view password) const;
    [[nodiscard]] result<void> export_pkcs12_file(const std::filesystem::path& path, std::string_view password) const;

    [[nodiscard]] result<certificate_collection> find(const by_fingerprint& filter) const;
    [[nodiscard]] result<certificate_collection> find(const by_subject& filter) const;
    [[nodiscard]] result<certificate_collection> find(const by_issuer& filter) const;
    [[nodiscard]] result<certificate_collection> find(const by_common_name& filter) const;
    [[nodiscard]] result<certificate_collection> find(const by_dns_san& filter) const;
    [[nodiscard]] result<certificate_collection> find(const by_serial_number& filter) const;
    [[nodiscard]] result<certificate_collection> find(valid_at filter) const;
    [[nodiscard]] result<certificate_collection> find_by_thumbprint(
        crypto::hash_algorithm algorithm, byte_view thumbprint) const;
    [[nodiscard]] result<certificate_collection> find_by_thumbprint(
        crypto::hash_algorithm algorithm, std::string_view hex) const;
    [[nodiscard]] result<certificate_collection> find_by_legacy_sha1_thumbprint(byte_view thumbprint) const;
    [[nodiscard]] result<certificate_collection> find_by_legacy_sha1_thumbprint(std::string_view hex) const;

private:
    friend class certificate_loader;
    friend class certificate_store;
    result<std::vector<certificate>::const_iterator> locate(const certificate& cert) const;
    template<class Predicate>
    result<certificate_collection> select(Predicate matches) const;
    result<certificate_collection> find_name(byte_view encoded, bool for_issuer) const;

    provider_context context_;
    std::vector<certificate> entries_;
};

enum class chain_trust_mode { system, custom_root_trust };
enum class revocation_mode { no_check = 0, offline = 2 };
enum class revocation_flag { end_certificate_only, entire_chain, exclude_root };

// No downloads or ambient revocation caches in either trust mode.
struct chain_policy {
    chain_policy() = default;
    explicit chain_policy(const provider_context& ctx) : custom_trust_store(ctx), extra_store(ctx) {}

    chain_trust_mode trust_mode = chain_trust_mode::system;
    certificate_collection custom_trust_store;
    certificate_collection extra_store;
    std::optional<std::chrono::sys_seconds> verification_time;
    // All requested application-purpose OIDs must be permitted by the path.
    std::vector<std::string> application_policy;
    x509::revocation_mode revocation_mode = x509::revocation_mode::no_check;
    x509::revocation_flag revocation_flag = x509::revocation_flag::exclude_root;
    std::vector<certificate_revocation_list> crls;
};

enum class chain_status_flags : std::uint32_t {
    none = 0,
    not_time_valid = 0x1,
    revoked = 0x4,
    not_signature_valid = 0x8,
    not_valid_for_usage = 0x10,
    untrusted_root = 0x20,
    revocation_status_unknown = 0x40,
    invalid_extension = 0x100,
    invalid_policy_constraints = 0x200,
    invalid_basic_constraints = 0x400,
    partial_chain = 0x10000,
    has_weak_signature = 0x100000,
    offline_revocation = 0x01000000,
    explicit_distrust = 0x04000000,
    has_not_supported_critical_extension = 0x08000000,
    other = 0x80000000
};

constexpr chain_status_flags operator|(chain_status_flags a, chain_status_flags b) noexcept
{
    return static_cast<chain_status_flags>(std::to_underlying(a) | std::to_underlying(b));
}

constexpr chain_status_flags operator&(chain_status_flags a, chain_status_flags b) noexcept
{
    return static_cast<chain_status_flags>(std::to_underlying(a) & std::to_underlying(b));
}

enum class revocation_status { not_checked, good, revoked, unknown };
enum class revocation_failure {
    none, missing_issuer, revoked_issuer, unauthorized_issuer, missing_evidence,
    wrong_issuer, stale, not_yet_valid, missing_next_update, invalid_signature
};

struct revocation_result {
    revocation_status status = revocation_status::not_checked;
    revocation_failure failure = revocation_failure::none;
    std::optional<std::size_t> crl_index{}; // Index in the supplied policy, for authenticated evidence.
};

struct chain_element {
    certificate cert;
    chain_status_flags status = chain_status_flags::none;
    std::uint32_t native_status = 0;
    revocation_result revocation{};
};

struct chain_result {
    bool trusted = false;
    chain_status_flags status = chain_status_flags::none;
    std::uint32_t native_status = 0;
    std::vector<chain_element> elements; // Leaf first; index is the certificate depth.
};

class chain {
public:
    [[nodiscard]] static result<chain_result> build(const certificate& leaf, const chain_policy& policy = {});
};

enum class store_name { my, root, certificate_authority };
enum class store_location { current_user, local_machine };
enum class open_mode { read_only, read_write };

struct directory_store_limits {
    std::size_t max_files = 4096;
    std::size_t max_der_bytes = 64 * 1024 * 1024;
    std::size_t max_certificates = 4096;
    std::size_t max_input_bytes = 128 * 1024 * 1024;
};

class certificate_store {
public:
    [[nodiscard]] static result<certificate_store> open_memory();
    [[nodiscard]] static result<certificate_store> open_memory(const provider_context& ctx);
    [[nodiscard]] static result<certificate_store> open(store_name name, store_location location,
        open_mode mode = open_mode::read_only);
    [[nodiscard]] static result<certificate_store> open(const provider_context& ctx, store_name name,
        store_location location, open_mode mode = open_mode::read_only);
    [[nodiscard]] static result<certificate_store> open_directory(const std::filesystem::path& path,
        open_mode mode = open_mode::read_only, directory_store_limits limits = {});
    [[nodiscard]] static result<certificate_store> open_directory(const provider_context& ctx,
        const std::filesystem::path& path, open_mode mode = open_mode::read_only, directory_store_limits limits = {});
    certificate_store(certificate_store&&) noexcept;
    certificate_store& operator=(certificate_store&&) noexcept;
    ~certificate_store();

    [[nodiscard]] result<certificate_collection> certificates() const;
    [[nodiscard]] result<void> add(const certificate& cert);
    [[nodiscard]] result<void> import_identity(const certificate& identity);
    // Copy an exportable key to a new non-exportable container in this store's scope.
    [[nodiscard]] result<void> import_identity(const certificate& identity, std::string_view key_name);
    [[nodiscard]] result<void> remove(const certificate& cert);

private:
    friend struct detail::store_impl;
    explicit certificate_store(std::unique_ptr<detail::store_impl> impl);
    result<void> install(const certificate& identity, std::optional<std::string_view> key_name);
    std::unique_ptr<detail::store_impl> impl_;
};

}
