import std;
import ssc.tls.openssl;
import ssc.tls.validation;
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

static bool require_full_handshake(SSL_CTX* ctx) noexcept
{
    constexpr auto options = SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION;
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    return SSL_CTX_get_session_cache_mode(ctx) == SSL_SESS_CACHE_OFF &&
        (SSL_CTX_set_options(ctx, options) & options) == options &&
        SSL_CTX_set_num_tickets(ctx, 0) == 1 && SSL_CTX_set_max_early_data(ctx, 0) == 1;
}

static bool missing_peer_certificate(int where) noexcept
{
    auto code = ERR_peek_last_error();
    return where == SSL_CB_WRITE_ALERT && ERR_GET_LIB(code) == ERR_LIB_SSL &&
        ERR_GET_REASON(code) == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE;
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

static result<unsigned> dns_flags(X509* cert)
{
    // OpenSSL 4.1 stopped consulting the CN by default. Opt in only when no DNS SAN exists.
    int critical = -1;
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(
        static_cast<GENERAL_NAMES*>(X509_get_ext_d2i(cert, NID_subject_alt_name, &critical, nullptr)), GENERAL_NAMES_free);
    if (!names && critical != -1) return failure("X509_get_ext_d2i(subjectAltName)");
    auto subject = X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT;
    for (int i = 0; names && i < sk_GENERAL_NAME_num(names.get()); ++i) {
        if (sk_GENERAL_NAME_value(names.get(), i)->type == GEN_DNS) {
            subject = X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
            break;
        }
    }
    return X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | subject;
}

static int verify_path(X509_STORE_CTX* ctx, X509_stack* issuers) noexcept
{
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
    return verified;
}

static int verify_purpose(X509_STORE_CTX* ctx, int purpose, x509::chain_result* evidence = nullptr) noexcept
{
    auto path = X509_STORE_CTX_get0_chain(ctx);
    const int count = sk_X509_num(path);
    if (count <= 0) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_UNSPECIFIED);
        return 0;
    }
    for (int i = 0; i < count; ++i) {
        auto cert = sk_X509_value(path, i);
        int allowed = check_purpose(cert, purpose, i != 0);
        if (allowed != 1) {
            if (evidence && allowed == 0) {
                auto& element = evidence->elements[i];
                element.status = element.status | x509::chain_status_flags::not_valid_for_usage;
                evidence->status = evidence->status | element.status;
                evidence->trusted = false;
                if (evidence->native_status != X509_V_OK) return 0; // Preserve the original path failure.
                evidence->native_status = element.native_status = X509_V_ERR_INVALID_PURPOSE;
            }
            X509_STORE_CTX_set_error_depth(ctx, i);
            X509_STORE_CTX_set_current_cert(ctx, cert);
            X509_STORE_CTX_set_error(ctx, allowed < 0 ? X509_V_ERR_UNSPECIFIED : X509_V_ERR_INVALID_PURPOSE);
            return 0;
        }
    }
    return 1;
}

template<int Purpose>
static int verify_peer(X509_STORE_CTX* ctx, void* data) noexcept
{
    return verify_path(ctx, static_cast<X509_stack*>(data)) == 1 && verify_purpose(ctx, Purpose);
}

static void free_issuers(X509_stack* issuers) noexcept
{
    sk_X509_pop_free(issuers, X509_free);
}

static int issuer_index()
{
    static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr,
        [](void*, void* data, CRYPTO_EX_DATA*, int, long, void*) { free_issuers(static_cast<X509_stack*>(data)); });
    return index;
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
        const int index = issuer_index();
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
        binding prepared(context, std::move(ctx), *policy, usage);
        auto status = configure_verification(prepared.handle_.get(), usage, context.trust_, prepared.system_trust_);
        if (!status) return std::unexpected(status.error());
        return prepared;
    }();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return prepared;
}

struct verification_context::state {
    provider_context provider;
    role usage;
    bool required;
    x509::chain_policy policy;
    remote_certificate_validation_callback callback;
    struct target {
        std::string host;
        x509::detail::backend::parsed_host parsed;
    };
    std::vector<target> targets;
    std::vector<x509::detail::openssl_chain_error> path_errors;
    std::unique_ptr<X509_stack, decltype(&free_issuers)> issuers{nullptr, free_issuers};
    std::optional<result<peer_validation_result>> outcome;
    int native_verdict = X509_V_OK;
    std::unique_ptr<SSL, decltype(&SSL_free)> session{nullptr, SSL_free};

    static int state_index()
    {
        static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
        return index;
    }

    static void on_alert(const SSL* ssl, int where, int) noexcept
    {
        // A required but absent client certificate fails before the verification hook.
        if (!missing_peer_certificate(where)) return;
        auto self = static_cast<state*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), state_index()));
        if (self && !self->outcome) {
            self->outcome = detail::missing_peer(true, {});
        }
    }

    static int collect_error(int ok, X509_STORE_CTX* ctx) noexcept
    {
        if (ok) return ok;
        const int code = X509_STORE_CTX_get_error(ctx);
        using enum x509::chain_status_flags;
        const auto status = x509::detail::openssl_chain_status(code);
        if (status == none || status == other || status == invalid_extension) return 0;
        auto ssl = static_cast<SSL*>(X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx()));
        auto self = ssl ? static_cast<state*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), state_index())) : nullptr;
        if (!self) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_INVALID_CALL);
            return 0;
        }
        try {
            self->path_errors.push_back({X509_STORE_CTX_get_error_depth(ctx), code});
        } catch (const std::bad_alloc&) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_OUT_OF_MEM);
            return 0;
        }
        // Continue this path for diagnostics only. Every recorded error still rejects by default.
        return 1;
    }

    result<void> configure_trust(SSL_CTX* ctx, SSL_CTX* original, bool replace)
    {
        if (!replace) {
            // Keep the exact trust snapshot used by the binding, even if the system bundle changed.
            SSL_CTX_set1_cert_store(ctx, SSL_CTX_get_cert_store(original));
            auto index = issuer_index();
            if (index < 0) return failure("SSL_CTX_get_ex_new_index");
            auto retained = static_cast<X509_stack*>(SSL_CTX_get_ex_data(original, index));
            if (retained) {
                issuers.reset(X509_chain_up_ref(retained));
                if (!issuers) return failure("X509_chain_up_ref");
            }
            return {};
        }

        issuers.reset(sk_X509_new_null());
        if (!issuers) return failure("sk_X509_new_null");
        std::optional<x509::certificate_collection> roots;
        if (policy.trust_mode == x509::chain_trust_mode::custom_root_trust) roots = policy.custom_trust_store;
        bytes fingerprints;
        auto loaded = x509::detail::openssl_load_peer_trust(SSL_CTX_get_cert_store(ctx), issuers.get(), roots, fingerprints);
        if (!loaded) return loaded;
        for (const auto& extra : policy.extra_store) {
            auto cert = x509::detail::openssl_handle(extra);
            if (X509_up_ref(cert) != 1) return failure("X509_up_ref");
            if (sk_X509_push(issuers.get(), cert) <= 0) {
                X509_free(cert);
                return failure("sk_X509_push");
            }
        }
        return {};
    }

    result<peer_validation_result> evaluate(X509_STORE_CTX* ctx)
    {
        using namespace std::chrono;
        const bool client = usage == role::client;
        const bool offline = policy.revocation_mode == x509::revocation_mode::offline;
        const auto at = policy.verification_time.value_or(floor<seconds>(system_clock::now()));
        X509_STORE_CTX_set_time(ctx, 0, at.time_since_epoch().count());
        auto previous = X509_STORE_CTX_get_verify_cb(ctx);
        X509_STORE_CTX_set_verify_cb(ctx, collect_error);
        const int path_verified = verify_path(ctx, issuers.get());
        X509_STORE_CTX_set_verify_cb(ctx, previous);
        if (path_verified == 1 && !path_errors.empty()) {
            // Preserve the first native failure for SSL_get_verify_result and the failing depth.
            auto [depth, first] = path_errors.front();
            auto chain = X509_STORE_CTX_get0_chain(ctx);
            if (!chain || depth < 0 || depth >= sk_X509_num(chain)) return failure("X509_STORE_CTX_get_error_depth");
            X509_STORE_CTX_set_error(ctx, first);
            X509_STORE_CTX_set_error_depth(ctx, depth);
            X509_STORE_CTX_set_current_cert(ctx, sk_X509_value(chain, depth));
        }
        const int code = X509_STORE_CTX_get_error(ctx);
        const bool clean = path_verified == 1 && path_errors.empty();
        if (path_verified < 0 || clean != (code == X509_V_OK) || code == X509_V_ERR_UNSPECIFIED ||
            code == X509_V_ERR_OUT_OF_MEM || code == X509_V_ERR_INVALID_CALL || code == X509_V_ERR_STORE_LOOKUP) {
            return failure("X509_verify_cert");
        }
        auto path = x509::detail::openssl_peer_chain(ctx, provider, policy, at, path_errors);
        if (!path) return std::unexpected(path.error());
        if (!verify_purpose(ctx, client ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT, &*path) &&
            X509_STORE_CTX_get_error(ctx) == X509_V_ERR_UNSPECIFIED) {
            return failure("X509_check_purpose");
        }
        // Check names independently: X509_verify_cert can stop before either trust or name is known.
        std::vector<std::size_t> matches;
        auto cert = X509_STORE_CTX_get0_cert(ctx);
        std::optional<unsigned> flags;
        for (std::size_t i = 0; i < targets.size(); ++i) {
            const auto& [host, parsed] = targets[i];
            int match;
            if (parsed.size) {
                auto address = reinterpret_cast<const unsigned char*>(parsed.address.data());
                match = X509_check_ip(cert, address, parsed.size, 0);
            } else {
                if (!flags) {
                    auto value = dns_flags(cert);
                    if (!value) return std::unexpected(value.error());
                    flags = *value;
                }
                match = X509_check_host(cert, host.data(), host.size(), *flags, nullptr);
            }
            if (match < 0) return failure(parsed.size ? "X509_check_ip" : "X509_check_host");
            if (match == 1) matches.push_back(i);
        }
        if (client && matches.empty() && path->trusted) {
            X509_STORE_CTX_set_error(ctx, targets.front().parsed.size ?
                X509_V_ERR_IP_ADDRESS_MISMATCH : X509_V_ERR_HOSTNAME_MISMATCH);
        }
        return detail::evaluate_peer(std::move(*path), offline, client, std::move(matches), callback);
    }

    static int verify(X509_STORE_CTX* ctx, void* data) noexcept
    {
        auto& self = *static_cast<state*>(data);
        if (self.outcome) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
            return 0;
        }
        // No exception, including one from application code, may escape through OpenSSL.
        try {
            self.outcome = self.evaluate(ctx);
        } catch (const std::bad_alloc&) {
            self.outcome = std::unexpected(error{std::make_error_code(std::errc::not_enough_memory), "TLS verification"});
        } catch (...) {
            self.outcome = std::unexpected(error{errc::provider_failure, "TLS verification callback threw"});
        }
        if (*self.outcome && (*self.outcome)->accepted) {
            // Keep the original verification code even when the application accepts a policy error.
            self.native_verdict = X509_STORE_CTX_get_error(ctx);
            return 1;
        }
        if (X509_STORE_CTX_get_error(ctx) == X509_V_OK) {
            X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
        }
        return 0;
    }
};

verification_context::verification_context(std::unique_ptr<state> value) noexcept : state_(std::move(value)) {}
verification_context::verification_context(verification_context&&) noexcept = default;
verification_context& verification_context::operator=(verification_context&&) noexcept = default;
verification_context::~verification_context() = default;

SSL* verification_context::native_handle() const & noexcept
{
    return state_ ? state_->session.get() : nullptr;
}

result<peer_validation_result> verification_context::verify_remote_certificate() const
{
    auto ssl = native_handle();
    if (!ssl) return std::unexpected(error{errc::invalid_state, "TLS verification context"});
    auto& outcome = state_->outcome;
    if (outcome && (!*outcome || !(*outcome)->accepted)) return *outcome;
    if (!SSL_is_init_finished(ssl)) return std::unexpected(error{errc::invalid_state, "TLS handshake incomplete"});
    if (SSL_session_reused(ssl) || SSL_get_verify_result(ssl) != state_->native_verdict) {
        return std::unexpected(error{errc::invalid_state, "TLS full verification required"});
    }
    if (!outcome) {
        if (state_->usage == role::client || (state_->required && !state_->callback) || SSL_get0_peer_certificate(ssl)) {
            return std::unexpected(error{errc::invalid_state, "missing TLS peer verification"});
        }
        outcome = std::unexpected(error{errc::invalid_state, "TLS verification in progress"});
        outcome = detail::missing_peer(state_->required, state_->callback);
    }
    return *outcome;
}

result<verification_context> binding::begin_verification(ssl_client_authentication_options options) const
{
    return begin(role::client, detail::target_hosts(options), true, std::move(options.certificate_chain_policy),
        std::move(options.remote_certificate_validation_callback));
}

result<verification_context> binding::begin_verification(ssl_server_authentication_options options) const
{
    return begin(role::server, {}, options.client_certificate_required, std::move(options.certificate_chain_policy),
        std::move(options.remote_certificate_validation_callback));
}

result<verification_context> binding::begin(role usage, std::vector<std::string> hosts, bool required,
    std::optional<x509::chain_policy> policy, remote_certificate_validation_callback callback) const
{
    if (!handle_) return std::unexpected(error{errc::invalid_state, "OpenSSL TLS binding"});
    if (usage != usage_) {
        return std::unexpected(error{errc::invalid_argument, "TLS authentication options"});
    }
    const bool client = usage == role::client;
    using x509::detail::backend;
    using state = verification_context::state;
    std::vector<state::target> targets;
    for (auto& host : hosts) {
        std::string_view normalized(host);
        auto parsed = backend::normalize_tls_host(normalized);
        if (!parsed) return std::unexpected(parsed.error());
        host.resize(normalized.size());
        targets.push_back({std::move(host), *parsed});
    }
    auto provider = backend::native(context_.target_certificate()).context;
    const bool replace = policy.has_value();
    if (!policy) {
        policy.emplace(provider);
        if (context_.trust_) {
            policy->trust_mode = x509::chain_trust_mode::custom_root_trust;
            policy->custom_trust_store = *context_.trust_;
        }
    }
    using eku = x509::enhanced_key_usage;
    const auto purpose = client ? eku::server_auth : eku::client_auth;
    if (!std::ranges::contains(policy->application_policy, purpose)) policy->application_policy.emplace_back(purpose);
    auto checked = backend::check_chain_policy(*policy, provider.selected_provider());
    if (!checked) return std::unexpected(checked.error());
    std::time_t time = checked->time_since_epoch().count();
    std::tm calendar{};
    if (!OPENSSL_gmtime(&time, &calendar)) return std::unexpected(error{errc::not_supported, "TLS verification time"});

    auto value = std::make_unique<state>(provider, usage, required, std::move(*policy), std::move(callback), std::move(targets));
    // Isolate the session cache, ticket keys, trust configuration and callback from the shared binding.
    owner ctx(SSL_CTX_new(client ? TLS_client_method() : TLS_server_method()));
    if (!ctx) return failure("SSL_CTX_new");
    if (!require_full_handshake(ctx.get())) return failure("TLS full handshake setup");
    auto installed = install(ctx.get(), context_, usage);
    if (!installed) return std::unexpected(installed.error());
    auto trust = value->configure_trust(ctx.get(), handle_.get(), replace);
    if (!trust) return std::unexpected(trust.error());
    if (SSL_CTX_set_purpose(ctx.get(), X509_PURPOSE_ANY) != 1) return failure("SSL_CTX_set_purpose");
    auto index = state::state_index();
    if (index < 0 || SSL_CTX_set_ex_data(ctx.get(), index, value.get()) != 1) return failure("SSL_CTX_set_ex_data");
    SSL_CTX_set_cert_verify_callback(ctx.get(), state::verify, value.get());
    if (required) {
        const bool reject_missing = !client && !value->callback;
        SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | (reject_missing ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), nullptr);
        if (reject_missing) SSL_CTX_set_info_callback(ctx.get(), state::on_alert);
    }
    value->session.reset(SSL_new(ctx.get()));
    auto ssl = value->session.get();
    if (!ssl) return failure("SSL_new");
    if (client) {
        SSL_set_connect_state(ssl);
    } else {
        SSL_set_accept_state(ssl);
    }
    return verification_context(std::move(value));
}

}
