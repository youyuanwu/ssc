#ifdef SSC_BUILD_MODULES
import std;
import ssc.crypto;
import ssc.crypto.backend;
#else
#include <ssc/crypto.hpp>
#include "backend.hpp"
#include <utility>
#endif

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

static result<detail::state_ptr> make_state(provider choice, hash_algorithm algorithm)
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::make_cng_hash(algorithm);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::make_openssl_hash(algorithm);
#endif
    default: return std::unexpected(error{errc::not_supported, "hasher::create"});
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
    if (!state_) return std::unexpected(error{errc::invalid_state, "hasher::update"});
    if (input.empty()) return {};
    auto status = state_->update(input);
    if (!status) state_.reset();
    return status;
}

result<digest> hasher::finish()
{
    if (!state_) return std::unexpected(error{errc::invalid_state, "hasher::finish"});
    auto state = std::move(state_);
    auto value = state->finish();
    if (!value) return std::unexpected(value.error());
    return digest{algorithm_, std::move(*value)};
}

result<digest> hash(hash_algorithm algorithm, byte_view input)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return hash(*ctx, algorithm, input);
}

result<digest> hash(const provider_context& ctx, hash_algorithm algorithm, byte_view input)
{
    auto stream = hasher::create(ctx, algorithm);
    if (!stream) return std::unexpected(stream.error());
    if (auto status = stream->update(input); !status) return std::unexpected(status.error());
    return stream->finish();
}

result<bytes> hmac_sha256(byte_view key, byte_view input)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return hmac_sha256(*ctx, key, input);
}

result<bytes> hmac_sha256(const provider_context& ctx, byte_view key, byte_view input)
{
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::cng_hmac_sha256(key, input);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::openssl_hmac_sha256(key, input);
#endif
    default: return std::unexpected(error{errc::not_supported, "hmac_sha256"});
    }
}

}
}
