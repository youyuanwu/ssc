#pragma once

#include <ssc/core.hpp>
#include <memory>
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

[[nodiscard]] std::error_code make_error_code(errc code) noexcept;

enum class hash_algorithm { sha256, sha384, sha512 };

struct digest {
    hash_algorithm algorithm;
    bytes value;
    bool operator==(const digest&) const = default;
};

[[nodiscard]] std::string to_hex(byte_view data);

namespace detail { struct hash_state; struct public_key_impl; }

class public_key {
public:
    [[nodiscard]] provider selected_provider() const noexcept;
    [[nodiscard]] std::string algorithm() const;
    [[nodiscard]] result<unsigned> key_size() const;
    [[nodiscard]] bytes export_subject_public_key_info() const;
    [[nodiscard]] result<std::string> export_subject_public_key_info_pem() const;
    [[nodiscard]] result<digest> spki_fingerprint(hash_algorithm algorithm) const;

private:
    friend struct detail::public_key_impl;
    explicit public_key(std::shared_ptr<const detail::public_key_impl> impl);
    std::shared_ptr<const detail::public_key_impl> impl_;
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

}
}

template<> struct std::is_error_code_enum<ssc::crypto::errc> : std::true_type {};
