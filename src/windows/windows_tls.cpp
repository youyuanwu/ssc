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

struct binding::state {
    role usage;
    std::optional<x509::certificate_collection> anonymous_trust;
    x509::certificate_collection_limits peer_limits;
    std::optional<certificate_context> context;
    crypto::detail::ncrypt_key_name key_name{};
    std::optional<x509::certificate> leaf;
    CredHandle handle{};
    bool acquired = false;

    ~state() { if (acquired) FreeCredentialsHandle(&handle); }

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
        const bool client = usage == role::client;
        SCH_CREDENTIALS credentials{};
        credentials.dwVersion = SCH_CREDENTIALS_VERSION;
        credentials.dwFlags = SCH_USE_STRONG_CRYPTO | SCH_SEND_AUX_RECORD |
            SCH_CRED_CACHE_ONLY_URL_RETRIEVAL_ON_CREATE | SCH_CRED_CACHE_ONLY_URL_RETRIEVAL |
            (client ? SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION : SCH_CRED_NO_SYSTEM_MAPPER);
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
    return state_ ? &state_->handle : nullptr;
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

result<bool> binding::verify_peer(CtxtHandle& connection, std::string_view expected_host) const
{
    if (!state_) return std::unexpected(error{errc::invalid_state, "Schannel TLS binding"});
    const bool client = state_->usage == role::client;
    if ((client && expected_host.empty()) || (!client && !expected_host.empty())) {
        return std::unexpected(error{errc::invalid_argument, "TLS expected host"});
    }
    PCCERT_CONTEXT remote = nullptr;
    auto status = QueryContextAttributesW(&connection, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote);
    if (status == SEC_E_NO_CREDENTIALS) return false;
    if (status) return failure("QueryContextAttributesW(remote certificate)", status);
    cert_owner peer(remote, CertFreeCertificateContext);
    if (!peer) return false;
    auto ctx = provider_context::create(provider::cng);
    if (!ctx) return std::unexpected(ctx.error());
    auto leaf = x509::certificate_loader::load(*ctx, encoded(remote));
    if (!leaf) return std::unexpected(leaf.error());
    x509::chain_policy policy(*ctx);
    policy.application_policy = {client ? eku::server_auth : eku::client_auth};
    if (state_->trust()) {
        policy.trust_mode = x509::chain_trust_mode::custom_root_trust;
        policy.custom_trust_store = *state_->trust();
    }
    auto issuers = peer_issuers(*ctx, remote, policy.extra_store, state_->peer_limits);
    if (!issuers) return std::unexpected(issuers.error());
    auto signing = permits_signing(*leaf);
    if (!signing || !*signing) return signing;
    if (client) return x509::detail::windows_verify_server(*leaf, policy, expected_host);
    auto path = x509::chain::build(*leaf, policy);
    if (!path) return std::unexpected(path.error());
    return path->trusted;
}

}
