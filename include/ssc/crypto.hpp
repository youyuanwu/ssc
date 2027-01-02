#pragma once

#include <ssc/core.hpp>
#include <memory>
#include <optional>
#include <string>

namespace ssc {

enum class provider { openssl, cng };

class provider_context {
public:
    [[nodiscard]] static bool available(provider choice) noexcept;
    [[nodiscard]] static result<provider_context> create() noexcept;
    [[nodiscard]] static result<provider_context> create(provider choice) noexcept;
    [[nodiscard]] provider selected_provider() const noexcept { return choice_; }

private:
    explicit provider_context(provider choice) noexcept : choice_(choice) {}
    provider choice_;
};

namespace crypto {

enum class errc { invalid_hash_algorithm = 1 };
enum class key_errc {
    invalid_key_size = 1, unsupported_curve, invalid_signature_scheme, incompatible_key,
    key_not_found, key_already_present, key_mismatch, invalid_key_encoding, key_not_exportable,
    key_decryption_failed, key_in_use
};

[[nodiscard]] std::error_code make_error_code(errc code) noexcept;
[[nodiscard]] std::error_code make_error_code(key_errc code) noexcept;

enum class hash_algorithm { sha256, sha384, sha512 };
enum class ec_curve { nist_p256 };
enum class signature_scheme { rsa_pss_sha256, ecdsa_p256_sha256, rsa_pkcs1_sha256 };
enum class private_key_format { pkcs8, rsa_pkcs1, ec_sec1 };
enum class key_export_policy { non_exportable, exportable };
enum class key_storage_location { current_user, local_machine };

struct digest {
    hash_algorithm algorithm;
    bytes value;
    bool operator==(const digest&) const = default;
};

[[nodiscard]] std::string to_hex(byte_view data);

namespace detail { struct hash_state; struct public_key_impl; struct private_key_impl; }

class public_key {
public:
    [[nodiscard]] provider selected_provider() const noexcept;
    [[nodiscard]] std::string algorithm() const;
    [[nodiscard]] result<unsigned> key_size() const;
    [[nodiscard]] result<bytes> encoded_key_value() const;
    [[nodiscard]] result<std::optional<bytes>> encoded_parameters() const;
    [[nodiscard]] bytes export_subject_public_key_info() const;
    [[nodiscard]] result<std::string> export_subject_public_key_info_pem() const;
    [[nodiscard]] result<digest> spki_fingerprint(hash_algorithm algorithm) const;
    [[nodiscard]] result<bool> verify(signature_scheme scheme, byte_view data, byte_view signature) const;

private:
    friend struct detail::public_key_impl;
    explicit public_key(std::shared_ptr<const detail::public_key_impl> impl);
    std::shared_ptr<const detail::public_key_impl> impl_;
};

class private_key {
public:
    [[nodiscard]] static result<private_key> generate_rsa(unsigned bits,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> generate_rsa(const provider_context& ctx, unsigned bits,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> generate_ec(ec_curve curve,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> generate_ec(const provider_context& ctx, ec_curve curve,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> create_persisted_rsa(const provider_context& ctx,
        key_storage_location location, std::string_view name, unsigned bits);
    [[nodiscard]] static result<private_key> create_persisted_ec(const provider_context& ctx,
        key_storage_location location, std::string_view name, ec_curve curve);
    [[nodiscard]] static result<private_key> open_persisted(const provider_context& ctx,
        key_storage_location location, std::string_view name);
    [[nodiscard]] static result<private_key> import_unencrypted_der(private_key_format format, byte_view input,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_unencrypted_der(const provider_context& ctx,
        private_key_format format, byte_view input, key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_from_pem(std::string_view pem,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_from_pem(const provider_context& ctx, std::string_view pem,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_encrypted_pkcs8(byte_view password, byte_view input,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_encrypted_pkcs8(const provider_context& ctx,
        byte_view password, byte_view input, key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_from_encrypted_pem(std::string_view pem, byte_view password,
        key_export_policy policy = key_export_policy::non_exportable);
    [[nodiscard]] static result<private_key> import_from_encrypted_pem(const provider_context& ctx,
        std::string_view pem, byte_view password, key_export_policy policy = key_export_policy::non_exportable);
    private_key(private_key&&) noexcept;
    private_key& operator=(private_key&&) noexcept;
    ~private_key();

    // Do not reuse the container name concurrently. Deletion does not revoke other open handles.
    [[nodiscard]] result<void> delete_persisted();
    [[nodiscard]] result<crypto::public_key> public_key() const;
    [[nodiscard]] result<secure_buffer> export_unencrypted_pkcs8() const;
    [[nodiscard]] result<secure_buffer> export_unencrypted_pkcs8_pem() const;
    [[nodiscard]] result<secure_buffer> export_encrypted_pkcs8(byte_view password, int iterations) const;
    [[nodiscard]] result<secure_buffer> export_encrypted_pkcs8_pem(byte_view password, int iterations) const;
    [[nodiscard]] result<bytes> sign(signature_scheme scheme, byte_view data) const;

private:
    friend struct detail::private_key_impl;
    explicit private_key(std::shared_ptr<const detail::private_key_impl> impl);
    static result<private_key> generate(const provider_context& ctx, signature_scheme scheme, unsigned bits,
        key_export_policy policy);
    std::shared_ptr<const detail::private_key_impl> impl_;
    bool manages_storage_ = false;
};

class hasher {
public:
    [[nodiscard]] static result<hasher> create(hash_algorithm algorithm);
    [[nodiscard]] static result<hasher> create(const provider_context& ctx, hash_algorithm algorithm);
    hasher(hasher&&) noexcept;
    hasher& operator=(hasher&&) noexcept;
    ~hasher();

    [[nodiscard]] result<void> update(byte_view input);
    [[nodiscard]] result<digest> finish();
    [[nodiscard]] result<digest> finish_and_reset();

private:
    hasher(hash_algorithm algorithm, std::unique_ptr<detail::hash_state> state);
    result<digest> complete(bool reset);
    hash_algorithm algorithm_;
    std::unique_ptr<detail::hash_state> state_;
};

[[nodiscard]] result<digest> hash(hash_algorithm algorithm, byte_view input);
[[nodiscard]] result<digest> hash(const provider_context& ctx, hash_algorithm algorithm, byte_view input);
[[nodiscard]] result<bytes> hmac_sha256(byte_view key, byte_view input);
[[nodiscard]] result<bytes> hmac_sha256(const provider_context& ctx, byte_view key, byte_view input);
[[nodiscard]] result<bytes> hmac_sha512(byte_view key, byte_view input);
[[nodiscard]] result<bytes> hmac_sha512(const provider_context& ctx, byte_view key, byte_view input);

}
}

template<> struct std::is_error_code_enum<ssc::crypto::errc> : std::true_type {};
template<> struct std::is_error_code_enum<ssc::crypto::key_errc> : std::true_type {};
