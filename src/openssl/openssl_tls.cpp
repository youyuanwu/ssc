import std;
import ssc.tls.openssl;
import ssc.native.openssl;
import ssc.crypto.openssl;
import ssc.crypto.keys;
import ssc.x509.backend;

using namespace ssc::native::openssl;

namespace ssc::tls::openssl {

void binding::release::operator()(SSL_CTX* ctx) const noexcept
{
    SSL_CTX_free(ctx);
}

bool binding::same_credential(const binding& other) const
{
    // A reloaded PEM has a fresh EVP_PKEY, but its public key was matched to the same leaf.
    return key_policy_ == other.key_policy_ && system_trust_ == other.system_trust_ &&
        context_.same_material(other.context_);
}

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

static int check_purpose(X509* cert, int purpose, int ca) noexcept
{
    const int allowed = X509_check_purpose(cert, purpose, ca);
    if (allowed != 0 || !(X509_get_extended_key_usage(cert) & XKU_ANYEKU)) return allowed;
    const int index = X509_get_ext_by_NID(cert, NID_ext_key_usage, -1);
    if (index < 0) return 0;

    // .NET treats Any EKU as unrestricted. Recheck all other TLS purpose
    // constraints on a temporary copy; never change the signed certificate.
    std::unique_ptr<X509, decltype(&X509_free)> copy(X509_dup(cert), X509_free);
    if (!copy) return -1;
    auto removed = X509_delete_ext(copy.get(), index);
    if (!removed) return -1;
    X509_EXTENSION_free(removed);
    return X509_check_purpose(copy.get(), purpose, ca);
}

template<int Purpose>
static int verify_peer(X509_STORE_CTX* ctx, void* data) noexcept
{
    auto issuers = static_cast<X509_stack*>(data);
    auto sent = X509_STORE_CTX_get0_untrusted(ctx);
    std::unique_ptr<X509_stack, decltype(&sk_X509_free)> candidates(nullptr, sk_X509_free);
    if (issuers) {
        // Borrow the certificates but not the stack: the peer chain is
        // observable through SSL_get_peer_cert_chain and must stay unchanged.
        candidates.reset(sent ? sk_X509_dup(sent) : sk_X509_new_null());
        if (!candidates) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_OUT_OF_MEM);
            return 0;
        }
        for (int i = 0; i < sk_X509_num(issuers); ++i) {
            if (sk_X509_push(candidates.get(), sk_X509_value(issuers, i)) <= 0) {
                X509_STORE_CTX_set_error(ctx, X509_V_ERR_OUT_OF_MEM);
                return 0;
            }
        }
        X509_STORE_CTX_set0_untrusted(ctx, candidates.get());
    }
    const int verified = X509_verify_cert(ctx);
    if (issuers) X509_STORE_CTX_set0_untrusted(ctx, sent);
    if (verified != 1) return 0;

    auto path = X509_STORE_CTX_get0_chain(ctx);
    const int count = sk_X509_num(path);
    if (count <= 0) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_UNSPECIFIED);
        return 0;
    }
    for (int i = 0; i < count; ++i) {
        auto cert = sk_X509_value(path, i);
        int allowed = check_purpose(cert, Purpose, i != 0);
        if (allowed != 1) {
            X509_STORE_CTX_set_error_depth(ctx, i);
            X509_STORE_CTX_set_current_cert(ctx, cert);
            X509_STORE_CTX_set_error(ctx, allowed < 0 ? X509_V_ERR_UNSPECIFIED : X509_V_ERR_INVALID_PURPOSE);
            return 0;
        }
    }
    return 1;
}

static void free_issuers(X509_stack* issuers) noexcept
{
    sk_X509_pop_free(issuers, X509_free);
}

static result<void> configure_verification(SSL_CTX* ctx, role usage,
    const std::optional<x509::certificate_collection>& trust, bytes& system_trust)
{
    auto store = SSL_CTX_get_cert_store(ctx);
    if (!store) return failure("SSL_CTX_get_cert_store");
    std::unique_ptr<X509_stack, decltype(&free_issuers)> issuers(sk_X509_new_null(), free_issuers);
    if (!issuers) return failure("sk_X509_new_null");
    auto loaded = x509::detail::openssl_load_peer_trust(store, issuers.get(), trust, system_trust);
    if (!loaded) return loaded;

    // Check the actual TLS role on every element after native path validation
    // rather than overriding a verification failure in a per-certificate callback.
    if (SSL_CTX_set_purpose(ctx, X509_PURPOSE_ANY) != 1) return failure("SSL_CTX_set_purpose");
    X509_stack* retained = nullptr;
    if (sk_X509_num(issuers.get()) > 0) {
        // SSL_new keeps the SSL_CTX alive. Tie the callback data to that same lifetime.
        static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr,
            [](void*, void* data, CRYPTO_EX_DATA*, int, long, void*) { free_issuers(static_cast<X509_stack*>(data)); });
        if (index < 0) return failure("SSL_CTX_get_ex_new_index");
        if (SSL_CTX_set_ex_data(ctx, index, issuers.get()) != 1) return failure("SSL_CTX_set_ex_data");
        retained = issuers.release();
    }
    SSL_CTX_set_cert_verify_callback(ctx, usage == role::client ?
        verify_peer<X509_PURPOSE_SSL_SERVER> : verify_peer<X509_PURPOSE_SSL_CLIENT>, retained);
    if (usage == role::client) SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    return {};
}

static result<crypto::key_export_policy> install(SSL_CTX* ctx, const certificate_context& context, role usage)
{
    auto leaf = x509::detail::openssl_handle(context.target_certificate());
    const int purpose = usage == role::client ? X509_PURPOSE_SSL_CLIENT : X509_PURPOSE_SSL_SERVER;
    const int allowed = check_purpose(leaf, purpose, 0);
    if (allowed < 0) return failure("X509_check_purpose");
    if (allowed != 1) return std::unexpected(error{crypto::key_errc::incompatible_key, "TLS certificate purpose"});

    auto key = context.target_certificate().get_private_key();
    if (!key) return std::unexpected(key.error());
    auto native = crypto::detail::openssl_handle(*key);
    if (!native) return std::unexpected(error{errc::provider_mismatch, "TLS private key"});

    std::unique_ptr<X509_stack, decltype(&sk_X509_free)> chain(sk_X509_new_null(), sk_X509_free);
    if (!chain) return failure("sk_X509_new_null");
    for (const auto& issuer : context.intermediate_certificates()) {
        auto cert = x509::detail::openssl_handle(issuer);
        if (!cert) return std::unexpected(error{errc::provider_mismatch, "TLS issuer"});
        if (sk_X509_push(chain.get(), cert) <= 0) return failure("sk_X509_push");
    }
    // Peer trust must not cause extra certificates to be sent with our identity.
    auto modes = SSL_CTX_ctrl(ctx, SSL_CTRL_MODE, SSL_MODE_NO_AUTO_CHAIN, nullptr);
    if (!(modes & SSL_MODE_NO_AUTO_CHAIN)) return failure("SSL_CTX_set_mode");
    if (SSL_CTX_use_cert_and_key(ctx, leaf, native, chain.get(), 0) != 1) return failure("SSL_CTX_use_cert_and_key");
    if (SSL_CTX_check_private_key(ctx) != 1) return failure("SSL_CTX_check_private_key");
    return crypto::detail::private_key_impl::retain(*key)->policy;
}

result<binding> binding::prepare(const certificate_context& context, role usage)
{
    if (usage != role::client && usage != role::server) return std::unexpected(error{errc::invalid_argument, "TLS role"});
    const auto& target = context.target_certificate();
    if (!target.has_private_key()) return std::unexpected(error{errc::invalid_state, "TLS certificate context"});
    if (target.selected_provider() != provider::openssl) {
        return std::unexpected(error{errc::provider_mismatch, "OpenSSL TLS binding"});
    }
    const bool marked = ERR_set_mark() == 1;
    auto prepared = [&]() -> result<binding> {
        owner ctx(SSL_CTX_new(usage == role::client ? TLS_client_method() : TLS_server_method()));
        if (!ctx) return failure("SSL_CTX_new");
        auto policy = install(ctx.get(), context, usage);
        if (!policy) return std::unexpected(policy.error());
        binding prepared(context, std::move(ctx), *policy);
        auto status = configure_verification(prepared.handle_.get(), usage, context.trust_, prepared.system_trust_);
        if (!status) return std::unexpected(status.error());
        return prepared;
    }();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return prepared;
}

}
