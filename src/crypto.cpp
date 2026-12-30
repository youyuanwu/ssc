#ifdef SSC_BUILD_MODULES
import std;
import ssc.crypto;
import ssc.crypto.backend;
#else
#include <ssc/crypto.hpp>
#include "backend.hpp"
#include <utility>
#endif

#include "public_key.hpp"

namespace ssc {

bool provider_context::available(provider choice) noexcept
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return true;
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return true;
#endif
    default: return false;
    }
}

result<provider_context> provider_context::create() noexcept
{
#ifdef SSC_ENABLE_CNG
    return create(provider::cng);
#else
    return create(provider::openssl);
#endif
}

result<provider_context> provider_context::create(provider choice) noexcept
{
    if (!available(choice)) {
        return std::unexpected(error{errc::not_supported, "provider_context::create"});
    }
    return provider_context(choice);
}

namespace crypto {

std::error_code make_error_code(errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.crypto"; }
        std::string message(int value) const override
        {
            switch (static_cast<errc>(value)) {
            case errc::invalid_hash_algorithm: return "Invalid hash algorithm";
            }
            return "Unknown SSC cryptography error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

std::string to_hex(byte_view data)
{
    constexpr std::string_view digits = "0123456789ABCDEF";
    std::string text;
    text.reserve(data.size() * 2);
    for (auto b : data) {
        auto value = std::to_integer<unsigned>(b);
        text += digits[value >> 4];
        text += digits[value & 15];
    }
    return text;
}

public_key::public_key(std::shared_ptr<const detail::public_key_impl> impl) : impl_(std::move(impl)) {}

provider public_key::selected_provider() const noexcept { return impl_->context.selected_provider(); }
std::string public_key::algorithm() const { return impl_->algorithm; }

result<unsigned> public_key::key_size() const
{
    if (impl_->algorithm != detail::rsa_oid && impl_->algorithm != detail::ec_oid) {
        return std::unexpected(error{ssc::errc::not_supported, "public_key::key_size"});
    }
    return impl_->key_size();
}

bytes public_key::export_subject_public_key_info() const
{
    return bytes(impl_->spki.begin(), impl_->spki.end());
}

result<std::string> public_key::export_subject_public_key_info_pem() const
{
    return detail::encode_pem(selected_provider(), impl_->spki, "PUBLIC KEY");
}

result<digest> public_key::spki_fingerprint(hash_algorithm algorithm) const
{
    return hash(impl_->context, algorithm, impl_->spki);
}

static result<detail::state_ptr> make_state(provider choice, hash_algorithm algorithm)
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::make_cng_hash(algorithm);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::make_openssl_hash(algorithm);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "hasher::create"});
    }
}

hasher::hasher(hash_algorithm algorithm, detail::state_ptr state)
    : algorithm_(algorithm), state_(std::move(state)) {}

hasher::hasher(hasher&&) noexcept = default;
hasher& hasher::operator=(hasher&&) noexcept = default;
hasher::~hasher() = default;

result<hasher> hasher::create(hash_algorithm algorithm)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return create(*ctx, algorithm);
}

result<hasher> hasher::create(const provider_context& ctx, hash_algorithm algorithm)
{
    auto state = make_state(ctx.selected_provider(), algorithm);
    if (!state) return std::unexpected(state.error());
    return hasher(algorithm, std::move(*state));
}

result<void> hasher::update(byte_view input)
{
    if (!state_) return std::unexpected(error{ssc::errc::invalid_state, "hasher::update"});
    if (input.empty()) return {};
    auto status = state_->update(input);
    if (!status) state_.reset();
    return status;
}

result<digest> hasher::complete(bool reset)
{
    if (!state_) return std::unexpected(error{ssc::errc::invalid_state,
        reset ? "hasher::finish_and_reset" : "hasher::finish"});
    auto value = state_->finish(reset);
    if (!value || !reset) state_.reset();
    if (!value) return std::unexpected(value.error());
    return digest{algorithm_, std::move(*value)};
}

result<digest> hasher::finish() { return complete(false); }
result<digest> hasher::finish_and_reset() { return complete(true); }

result<digest> hash(hash_algorithm algorithm, byte_view input)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return hash(*ctx, algorithm, input);
}

result<digest> hash(const provider_context& ctx, hash_algorithm algorithm, byte_view input)
{
    auto tag = [algorithm](bytes value) { return digest{algorithm, std::move(value)}; };
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::cng_digest(algorithm, input).transform(tag);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_digest(algorithm, input).transform(tag);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "hash"});
    }
}

result<bytes> hmac_sha256(byte_view key, byte_view input)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return hmac_sha256(*ctx, key, input);
}

static result<bytes> hmac(const provider_context& ctx, hash_algorithm algorithm, byte_view key, byte_view input)
{
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::cng_hmac(algorithm, key, input);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_hmac(algorithm, key, input);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "hmac"});
    }
}

result<bytes> hmac_sha256(const provider_context& ctx, byte_view key, byte_view input)
{
    return hmac(ctx, hash_algorithm::sha256, key, input);
}

result<bytes> hmac_sha512(byte_view key, byte_view input)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return hmac_sha512(*ctx, key, input);
}

result<bytes> hmac_sha512(const provider_context& ctx, byte_view key, byte_view input)
{
    return hmac(ctx, hash_algorithm::sha512, key, input);
}

}
}
