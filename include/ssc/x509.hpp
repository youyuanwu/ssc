#pragma once

#include <ssc/crypto.hpp>
#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>

namespace ssc::x509 {

namespace detail {
    struct backend;
    struct certificate_impl;
}

struct certificate_limits {
    std::size_t max_input_bytes = 2 * 1024 * 1024;
    std::size_t max_der_bytes = 1024 * 1024;
    std::size_t max_depth = 32;
    std::size_t max_elements = 16384;
};

struct name_attribute {
    std::string oid;
    bytes encoded_value;
    std::optional<std::string> text;
};

using relative_distinguished_name = std::vector<name_attribute>;

class distinguished_name {
public:
    [[nodiscard]] static result<distinguished_name> from_der(byte_view der);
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

struct basic_constraints {
    static constexpr std::string_view oid = "2.5.29.19";
    bool ca = false;
    std::optional<std::uint32_t> path_length;
};

struct key_usage {
    static constexpr std::string_view oid = "2.5.29.15";
    bool digital_signature;
    bool content_commitment;
    bool key_encipherment;
    bool data_encipherment;
    bool key_agreement;
    bool key_cert_sign;
    bool crl_sign;
    bool encipher_only;
    bool decipher_only;
};

struct enhanced_key_usage {
    static constexpr std::string_view oid = "2.5.29.37";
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

class extension_collection {
public:
    [[nodiscard]] auto begin() const noexcept { return entries_.begin(); }
    [[nodiscard]] auto end() const noexcept { return entries_.end(); }
    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }

    template<class T>
    [[nodiscard]] result<std::optional<T>> get() const
    {
        const extension* found = nullptr;
        for (const auto& entry : entries_) {
            if (entry.oid != T::oid) continue;
            if (found) return std::unexpected(error{errc::invalid_data, "duplicate extension"});
            found = &entry;
        }
        if (!found) return std::optional<T>{};
        auto checked = check_value(found->value);
        if (!checked) return std::unexpected(checked.error());
        T value{};
        auto status = decode(found->value, value);
        if (!status) return std::unexpected(status.error());
        return std::optional<T>{std::move(value)};
    }

private:
    friend class certificate;
    result<void> check_value(byte_view der) const;
    certificate_limits limits_;
    const detail::backend* backend_ = nullptr;
    result<void> decode(byte_view der, basic_constraints& value) const;
    result<void> decode(byte_view der, key_usage& value) const;
    result<void> decode(byte_view der, enhanced_key_usage& value) const;
    result<void> decode(byte_view der, subject_alternative_name& value) const;
    std::vector<extension> entries_;
};

class certificate {
public:
    [[nodiscard]] provider selected_provider() const noexcept;
    [[nodiscard]] result<distinguished_name> subject() const;
    [[nodiscard]] result<distinguished_name> issuer() const;
    [[nodiscard]] result<bytes> serial_number() const;
    [[nodiscard]] result<std::chrono::sys_seconds> not_before() const;
    [[nodiscard]] result<std::chrono::sys_seconds> not_after() const;
    [[nodiscard]] result<extension_collection> extensions() const;
    [[nodiscard]] result<crypto::digest> fingerprint(crypto::hash_algorithm algorithm) const;
    [[nodiscard]] bytes export_der() const;
    [[nodiscard]] result<std::string> export_pem() const;

private:
    friend class certificate_loader;
    explicit certificate(std::shared_ptr<const detail::certificate_impl> impl) : impl_(std::move(impl)) {}
    std::shared_ptr<const detail::certificate_impl> impl_;
};

class certificate_loader {
public:
    [[nodiscard]] static result<certificate> load(byte_view input, certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load(const provider_context& ctx, byte_view input,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_file(const std::filesystem::path& path,
        certificate_limits limits = {});
    [[nodiscard]] static result<certificate> load_file(const provider_context& ctx,
        const std::filesystem::path& path, certificate_limits limits = {});

private:
    static result<certificate> load_der(const provider_context& ctx, bytes input, certificate_limits limits);
};

}
