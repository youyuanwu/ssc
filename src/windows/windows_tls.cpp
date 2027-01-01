import std;
import ssc.tls.schannel;
import ssc.native.windows;
import ssc.crypto.windows;
import ssc.x509.backend;

using namespace ssc::native::windows;

namespace ssc::tls::schannel {

using cert_owner = std::unique_ptr<const CERT_CONTEXT, decltype(&CertFreeCertificateContext)>;
using eku = x509::enhanced_key_usage;

static std::unexpected<error> failure(std::string_view operation, SECURITY_STATUS status)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::sspi, static_cast<DWORD>(status)});
}

static result<bool> permits_signing(const x509::certificate& cert)
{
    auto usage = cert.get_extension<x509::key_usage>();
    if (!usage) return std::unexpected(usage.error());
    return !*usage || (*usage)->value.has(x509::key_usage_flags::digital_signature);
}

static result<void> check_identity(const x509::certificate& target, role usage,
    std::span<const x509::certificate> required)
{
    auto signing = permits_signing(target);
    if (!signing) return std::unexpected(signing.error());
    // Let Crypt32 apply Microsoft Application Policies before EKU. Local trust is not required.
    x509::chain_policy policy;
    policy.application_policy = {usage == role::client ? eku::client_auth : eku::server_auth};
    auto system = x509::chain::build(target, policy);
    if (!system) return std::unexpected(system.error());
    using enum x509::chain_status_flags;
    if ((system->status & (invalid_extension | invalid_policy_constraints)) != none) {
        return std::unexpected(error{x509::certificate_errc::invalid_extension, "TLS application policy"});
    }
    if (!*signing || (system->status & not_valid_for_usage) != none) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "TLS certificate purpose"});
    }
    // Schannel builds the outgoing chain outside this process, ignoring private memory stores.
    auto available = std::span(system->elements).subspan(1);
    for (const auto& cert : required) {
        if (available.empty() || !std::ranges::equal(available.front().cert.raw_data(), cert.raw_data())) {
            return std::unexpected(error{errc::not_supported, "Schannel requires a provisioned intermediate"});
        }
        available = available.subspan(1);
    }
    return {};
}

struct credential {
    CredHandle handle{};
    bool acquired = false;

    credential() = default;
    credential(const credential&) = delete;
    credential& operator=(const credential&) = delete;
    ~credential() { if (acquired) FreeCredentialsHandle(&handle); }

    result<void> acquire(role usage, const std::optional<x509::certificate>& leaf, bool isolated)
    {
        const bool client = usage == role::client;
        SCH_CREDENTIALS credentials{};
        credentials.dwVersion = SCH_CREDENTIALS_VERSION;
        credentials.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_SEND_AUX_RECORD |
            SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE | SCH_CRED_CACHE_ONLY_URL_RETRIEVAL |
            (client ? SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION : SCH_CRED_NO_SYSTEM_MAPPER);
        if (isolated && !client) credentials.dwFlags |= SCH_CRED_DISABLE_RECONNECTS;
        auto cert = leaf ? x509::detail::windows_handle(*leaf) : nullptr;
        if (cert) {
            credentials.cCreds = 1;
            credentials.paCred = &cert;
        }
        std::wstring package(UNISP_NAME_W);
        TimeStamp expiry{};
        auto status = AcquireCredentialsHandleW(nullptr, package.data(),
            client ? SECPKG_CRED_OUTBOUND : SECPKG_CRED_INBOUND, nullptr, &credentials,
            nullptr, nullptr, &handle, &expiry);
        if (status) return failure("AcquireCredentialsHandleW", status);
        acquired = true;
        return {};
    }
};

struct binding::state {
    role usage;
    std::optional<x509::certificate_collection> anonymous_trust;
    x509::certificate_collection_limits peer_limits;
    std::optional<certificate_context> context;
    crypto::detail::ncrypt_key_name key_name{};
    std::optional<x509::certificate> leaf;
    credential raw;

    const std::optional<x509::certificate_collection>& trust() const
    {
        return context ? context->trust_ : anonymous_trust;
    }

    result<void> install(const certificate_context& context)
    {
        const auto& target = context.target_certificate();
        auto required = context.intermediate_certificates();
        if (context.includes_root_) required = required.first(required.size() - 1);
        if (auto check = check_identity(target, usage, required); !check) return check;
        auto key = target.get_private_key();
        if (!key) return std::unexpected(key.error());
        auto name = crypto::detail::persisted_name(*key);
        if (!name) return std::unexpected(name.error());
        auto staged = x509::detail::windows_stage_identity(target, name->name,
            name->location == crypto::key_storage_location::local_machine);
        if (!staged) return std::unexpected(staged.error());
        // Reopen the named key silently and compare its public key before handing the reference to SSPI.
        auto verified = staged->get_private_key();
        if (!verified) return std::unexpected(verified.error());
        leaf = std::move(*staged);
        key_name = std::move(*name);
        this->context = context;
        return {};
    }

    result<void> acquire()
    {
        if (trust()) {
            auto checked = x509::detail::backend::check_chain_store(*trust(), provider::cng, peer_limits);
            if (!checked) return checked;
        }
        return raw.acquire(usage, leaf, false);
    }
};

binding::binding(std::unique_ptr<state> value) noexcept : state_(std::move(value)) {}
binding::binding(binding&&) noexcept = default;
binding& binding::operator=(binding&&) noexcept = default;
binding::~binding() = default;

bool binding::same_credential(const binding& other) const
{
    return state_->key_name.location == other.state_->key_name.location &&
        state_->key_name.name == other.state_->key_name.name &&
        state_->context->same_material(*other.state_->context);
}

CredHandle* binding::native_handle() const & noexcept
{
    return state_ ? &state_->raw.handle : nullptr;
}

result<binding> binding::prepare(const certificate_context& context, role usage)
{
    if (usage != role::client && usage != role::server) return std::unexpected(error{errc::invalid_argument, "TLS role"});
    const auto& target = context.target_certificate();
    if (!target.has_private_key()) return std::unexpected(error{errc::invalid_state, "TLS certificate context"});
    if (target.selected_provider() != provider::cng) {
        return std::unexpected(error{errc::provider_mismatch, "Schannel TLS binding"});
    }
    auto value = std::make_unique<state>();
    value->usage = usage;
    if (auto status = value->install(context); !status) return std::unexpected(status.error());
    if (auto status = value->acquire(); !status) return std::unexpected(status.error());
    return binding(std::move(value));
}

result<binding> binding::prepare_client(std::optional<certificate_trust> trust)
{
    auto value = std::make_unique<state>();
    value->usage = role::client;
    if (trust) value->anonymous_trust = std::move(trust->certificates_);
    if (auto status = value->acquire(); !status) return std::unexpected(status.error());
    return binding(std::move(value));
}

static byte_view encoded(PCCERT_CONTEXT cert)
{
    return std::as_bytes(std::span(cert->pbCertEncoded, cert->cbCertEncoded));
}

static result<void> peer_issuers(const provider_context& ctx, PCCERT_CONTEXT peer, x509::certificate_collection& extra,
    x509::certificate_collection_limits remaining)
{
    if (!peer->hCertStore) return {};
    cert_owner cursor(nullptr, CertFreeCertificateContext);
    for (;;) {
        cursor.reset(CertEnumCertificatesInStore(peer->hCertStore, cursor.release()));
        if (!cursor) {
            auto code = GetLastError();
            if (code == CRYPT_E_NOT_FOUND || code == ERROR_NO_MORE_FILES) return {};
            return std::unexpected(error{errc::provider_failure, "CertEnumCertificatesInStore", error_source::crypt32, code});
        }
        auto der = encoded(cursor.get());
        if (std::ranges::equal(der, encoded(peer))) continue;
        if (!remaining.max_certificates || der.size() > remaining.max_input_bytes) {
            return std::unexpected(error{errc::limit_exceeded, "Schannel peer chain"});
        }
        --remaining.max_certificates;
        remaining.max_input_bytes -= der.size();
        auto issuer = x509::certificate_loader::load(ctx, der);
        if (!issuer) return std::unexpected(issuer.error());
        if (auto added = extra.add(*issuer); !added) return std::unexpected(added.error());
    }
}

static x509::chain_policy default_policy(const provider_context& ctx,
    const std::optional<x509::certificate_collection>& trust)
{
    x509::chain_policy policy(ctx);
    if (trust) {
        policy.trust_mode = x509::chain_trust_mode::custom_root_trust;
        policy.custom_trust_store = *trust;
    }
    return policy;
}

static result<peer_validation_result> evaluate(CtxtHandle& connection, const provider_context& ctx,
    std::wstring& target, bool required, x509::chain_policy& policy, x509::certificate_collection_limits limits,
    const remote_certificate_validation_callback& callback)
{
    using enum validation_stage_status;
    using enum x509::chain_status_flags;
    peer_validation_result peer;
    auto& stages = peer.stages;
    const bool offline = policy.revocation_mode == x509::revocation_mode::offline;
    if (required) {
        stages.path = stages.purpose = incomplete;
        if (!target.empty()) stages.name = incomplete;
        if (offline) stages.revocation = incomplete;
        if (callback) stages.callback = incomplete;
    }
    PCCERT_CONTEXT remote = nullptr;
    auto status = QueryContextAttributesW(&connection, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote);
    if (status == SEC_E_NO_CREDENTIALS) {
        peer.errors = ssl_policy_errors::remote_certificate_not_available;
        peer.accepted = !required;
        return peer;
    }
    if (status) return failure("QueryContextAttributesW(remote certificate)", status);
    cert_owner owner(remote, CertFreeCertificateContext);
    if (!remote) return std::unexpected(error{errc::provider_failure, "Schannel remote certificate", error_source::sspi});
    auto leaf = x509::certificate_loader::load(ctx, encoded(remote));
    if (!leaf) return std::unexpected(leaf.error());
    auto issuers = peer_issuers(ctx, remote, policy.extra_store, limits);
    if (!issuers) return std::unexpected(issuers.error());
    auto signing = permits_signing(*leaf);
    if (!signing) return std::unexpected(signing.error());
    std::optional<bool> name_match;
    auto path = x509::detail::windows_peer_chain(*leaf, policy, target, name_match);
    if (!path) return std::unexpected(path.error());
    if (!*signing) {
        path->elements.front().status = path->elements.front().status | not_valid_for_usage;
        path->status = path->status | not_valid_for_usage;
        path->trusted = false;
    }
    constexpr auto revocation_errors = revoked | revocation_status_unknown | offline_revocation;
    stages.path = (path->status & (not_valid_for_usage | revocation_errors)) == path->status ? passed : failed;
    stages.purpose = (path->status & not_valid_for_usage) == none ? passed : failed;
    if (offline) stages.revocation = (path->status & revocation_errors) == none ? passed : failed;
    if (!path->trusted) peer.errors = ssl_policy_errors::remote_certificate_chain_errors;
    if (name_match) {
        stages.name = *name_match ? passed : failed;
        if (!*name_match) peer.errors = peer.errors | ssl_policy_errors::remote_certificate_name_mismatch;
    }
    peer.certificate = std::move(*leaf);
    peer.chain = std::move(*path);
    if (peer.errors != ssl_policy_errors::none) return peer;
    if (stages.name == incomplete) return std::unexpected(error{errc::provider_failure, "Schannel name verification"});
    if (callback) {
        try {
            auto allowed = callback(*peer.certificate, *peer.chain);
            if (!allowed) return std::unexpected(allowed.error());
            stages.callback = *allowed ? passed : failed;
            if (!*allowed) return peer;
        } catch (const std::bad_alloc&) {
            return std::unexpected(error{std::make_error_code(std::errc::not_enough_memory), "TLS verification"});
        } catch (...) {
            return std::unexpected(error{errc::provider_failure, "TLS verification callback threw"});
        }
    }
    peer.accepted = true;
    return peer;
}

result<bool> binding::verify_peer(CtxtHandle& connection, std::string_view expected_host) const
{
    if (!state_) return std::unexpected(error{errc::invalid_state, "Schannel TLS binding"});
    const bool client = state_->usage == role::client;
    if (!client && !expected_host.empty()) return std::unexpected(error{errc::invalid_argument, "TLS expected host"});
    std::wstring target;
    if (client) {
        auto name = x509::detail::windows_server_name(expected_host);
        if (!name) return std::unexpected(name.error());
        target = std::move(*name);
    }
    auto ctx = provider_context::create(provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    auto policy = default_policy(*ctx, state_->trust());
    policy.application_policy = {client ? eku::server_auth : eku::client_auth};
    return evaluate(connection, *ctx, target, true, policy, state_->peer_limits, {}).transform(
        [](const peer_validation_result& peer) { return peer.accepted; });
}

struct verification_context::state {
    provider_context provider;
    std::wstring target;
    bool required;
    x509::chain_policy policy;
    x509::certificate_collection_limits peer_limits;
    remote_certificate_validation_callback callback;
    std::optional<result<peer_validation_result>> outcome;
    credential credentials;
    CtxtHandle connection{};

    ~state() { if (SecIsValidHandle(&connection)) DeleteSecurityContext(&connection); }
};

verification_context::verification_context(std::unique_ptr<state> value) noexcept : state_(std::move(value)) {}
verification_context::verification_context(verification_context&&) noexcept = default;
verification_context& verification_context::operator=(verification_context&&) noexcept = default;
verification_context::~verification_context() = default;

CredHandle* verification_context::credential_handle() const & noexcept
{
    return state_ ? &state_->credentials.handle : nullptr;
}

CtxtHandle* verification_context::native_handle() const & noexcept
{
    return state_ ? &state_->connection : nullptr;
}

std::wstring_view verification_context::target_name() const & noexcept
{
    return state_ ? std::wstring_view(state_->target) : std::wstring_view{};
}

unsigned long verification_context::request_flags() const noexcept
{
    if (!state_) return 0;
    if (!state_->target.empty()) {
        return ISC_REQ_STREAM | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT |
            ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION;
    }
    return ASC_REQ_STREAM | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_CONFIDENTIALITY |
        ASC_REQ_EXTENDED_ERROR | (state_->required ? ASC_REQ_MUTUAL_AUTH : 0);
}

result<peer_validation_result> verification_context::verify_remote_certificate() const
{
    if (!state_) return std::unexpected(error{errc::invalid_state, "TLS verification context"});
    auto& s = *state_;
    if (s.outcome) return *s.outcome;
    if (!SecIsValidHandle(&s.connection)) return std::unexpected(error{errc::invalid_state, "TLS handshake incomplete"});
    SecPkgContext_SessionInfo session{};
    auto status = QueryContextAttributesW(&s.connection, SECPKG_ATTR_SESSION_INFO, &session);
    if (status == SEC_E_INVALID_HANDLE) return std::unexpected(error{errc::invalid_state, "TLS handshake incomplete"});
    if (status) return failure("QueryContextAttributesW(session info)", status);
    if (session.dwFlags & SSL_SESSION_RECONNECT) {
        return std::unexpected(error{errc::invalid_state, "TLS full verification required"});
    }
    // A callback cannot recursively evaluate the same connection.
    s.outcome = std::unexpected(error{errc::invalid_state, "TLS verification in progress"});
    s.outcome = evaluate(s.connection, s.provider, s.target, s.required, s.policy, s.peer_limits, s.callback);
    return *s.outcome;
}

result<verification_context> binding::begin_verification(ssl_client_authentication_options options) const
{
    return begin(role::client, std::move(options.target_host), true, std::move(options.certificate_chain_policy),
        std::move(options.remote_certificate_validation_callback));
}

result<verification_context> binding::begin_verification(ssl_server_authentication_options options) const
{
    return begin(role::server, {}, options.client_certificate_required, std::move(options.certificate_chain_policy),
        std::move(options.remote_certificate_validation_callback));
}

result<verification_context> binding::begin(role usage, std::string host, bool required,
    std::optional<x509::chain_policy> policy, remote_certificate_validation_callback callback) const
{
    if (!state_) return std::unexpected(error{errc::invalid_state, "Schannel TLS binding"});
    if (usage != state_->usage || (!required && callback)) {
        return std::unexpected(error{errc::invalid_argument, "TLS authentication options"});
    }
    const bool client = usage == role::client;
    std::wstring target;
    if (client) {
        auto name = x509::detail::windows_server_name(host);
        if (!name) return std::unexpected(name.error());
        target = std::move(*name);
    }
    auto ctx = provider_context::create(provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    if (!policy) policy = default_policy(*ctx, state_->trust());
    if (policy->extra_store.empty()) policy->extra_store = x509::certificate_collection(*ctx);
    const auto purpose = client ? eku::server_auth : eku::client_auth;
    if (!std::ranges::contains(policy->application_policy, purpose)) policy->application_policy.emplace_back(purpose);
    x509::certificate_collection_limits limits;
    auto checked = x509::detail::backend::check_chain_policy(*policy, provider::cng, &limits);
    if (!checked) return std::unexpected(checked.error());
    auto value = std::make_unique<verification_context::state>(*ctx, std::move(target), required,
        std::move(*policy), limits, std::move(callback));
    SecInvalidateHandle(&value->connection);
    // A fresh credential keeps the client cache separate even from a warm raw binding.
    auto acquired = value->credentials.acquire(usage, state_->leaf, true);
    if (!acquired) return std::unexpected(acquired.error());
    return verification_context(std::move(value));
}

}
