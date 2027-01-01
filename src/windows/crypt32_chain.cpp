module ssc.x509.backend;
import std;
import ssc.native.windows;
import :windows_names;
import :windows_certificate;

using namespace ssc::native::windows;

namespace ssc::x509::detail {

using namespace windows;

static result<store_handle> chain_store(const certificate_collection& certificates)
{
    store_handle store(CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr));
    if (!store) return win_error("CertOpenStore", errc::provider_failure);
    for (const auto& cert : certificates) {
        auto der = windows_handle(cert);
        if (!CertAddEncodedCertificateToStore(store.get(), X509_ASN_ENCODING, der->pbCertEncoded,
            der->cbCertEncoded, CERT_STORE_ADD_ALWAYS, nullptr)) {
            return win_error("CertAddEncodedCertificateToStore", errc::provider_failure);
        }
    }
    return store;
}

static chain_status_flags chain_status(DWORD errors)
{
    // These portable flags use the corresponding .NET and CERT_TRUST_STATUS bits.
    using enum chain_status_flags;
    constexpr auto known = std::to_underlying(not_time_valid | revoked | not_signature_valid | not_valid_for_usage |
        untrusted_root | invalid_extension | invalid_policy_constraints | invalid_basic_constraints | partial_chain |
        has_weak_signature | explicit_distrust | has_not_supported_critical_extension |
        revocation_status_unknown | offline_revocation);
    auto flags = static_cast<chain_status_flags>(errors & known);
    return (errors & ~known) ? flags | other : flags;
}

static result<chain_result> build_chain(const certificate& leaf, const chain_policy& policy,
    std::chrono::sys_seconds time, std::span<std::wstring> targets,
    std::optional<std::vector<std::size_t>>& matches)
{
    auto extra = chain_store(policy.extra_store);
    if (!extra) return std::unexpected(extra.error());
    constexpr DWORD offline = CERT_CHAIN_DISABLE_AIA | CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL;
    const bool custom = policy.trust_mode == chain_trust_mode::custom_root_trust;
    store_handle roots;
    // A null engine selects the current user's system chain engine.
    std::unique_ptr<void, decltype(&CertFreeCertificateChainEngine)> engine(nullptr, CertFreeCertificateChainEngine);
    if (custom) {
        auto store = chain_store(policy.custom_trust_store);
        if (!store) return std::unexpected(store.error());
        roots = std::move(*store);
        CERT_CHAIN_ENGINE_CONFIG config{};
        config.cbSize = sizeof(config);
        config.hExclusiveRoot = roots.get();
        config.dwFlags = offline;
        HCERTCHAINENGINE raw_engine = nullptr;
        if (!CertCreateCertificateChainEngine(&config, &raw_engine)) {
            return win_error("CertCreateCertificateChainEngine", errc::provider_failure);
        }
        engine.reset(raw_engine);
    }

    // A system-store leaf must not bring its original store or context properties into the evaluation.
    auto source = windows_handle(leaf);
    windows_certificate::owner target(CertCreateCertificateContext(X509_ASN_ENCODING,
        source->pbCertEncoded, source->cbCertEncoded), CertFreeCertificateContext);
    if (!target) return win_error("CertCreateCertificateContext", errc::provider_failure);
    auto at = file_time(time);
    CERT_CHAIN_PARA parameters{};
    parameters.cbSize = sizeof(parameters);
    auto purposes = purpose_ids(policy.application_policy);
    if (!purposes.empty()) {
        parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
        parameters.RequestedUsage.Usage = {static_cast<DWORD>(purposes.size()), purposes.data()};
    }
    PCCERT_CHAIN_CONTEXT raw_chain = nullptr;
    if (!CertGetCertificateChain(engine.get(), target.get(), &at, extra->get(), &parameters,
        offline | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE, nullptr, &raw_chain)) {
        return win_error("CertGetCertificateChain", errc::provider_failure);
    }
    std::unique_ptr<const CERT_CHAIN_CONTEXT, decltype(&CertFreeCertificateChain)> path(raw_chain, CertFreeCertificateChain);
    if (!path->cChain || (custom && path->cChain != 1) || !path->rgpChain[0]->cElement) {
        return std::unexpected(error{errc::provider_failure, "Crypt32 simple chain", error_source::crypt32});
    }
    CERT_CHAIN_POLICY_PARA base{};
    base.cbSize = sizeof(base);
    CERT_CHAIN_POLICY_STATUS verdict{};
    verdict.cbSize = sizeof(verdict);
    if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, path.get(), &base, &verdict)) {
        return win_error("CertVerifyCertificateChainPolicy", errc::provider_failure);
    }
    chain_result result;
    result.native_status = path->TrustStatus.dwErrorStatus;
    result.status = chain_status(result.native_status);
    if (verdict.dwError && !result.native_status) {
        result.native_status = verdict.dwError;
        result.status = chain_status_flags::other;
    }
    if (!targets.empty()) {
        // Like SslStream, diagnose the name on the same path even if the chain failed.
        // Ignore unrelated errors only for this diagnostic, never for the trust decision.
        if (result.native_status) {
            base.dwFlags = CERT_CHAIN_POLICY_ALLOW_UNKNOWN_CA_FLAG | CERT_CHAIN_POLICY_IGNORE_ALL_NOT_TIME_VALID_FLAGS |
                CERT_CHAIN_POLICY_IGNORE_NOT_TIME_NESTED_FLAG | CERT_CHAIN_POLICY_IGNORE_INVALID_BASIC_CONSTRAINTS_FLAG |
                CERT_CHAIN_POLICY_IGNORE_WRONG_USAGE_FLAG | CERT_CHAIN_POLICY_IGNORE_INVALID_POLICY_FLAG |
                CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS | CERT_CHAIN_POLICY_IGNORE_NOT_SUPPORTED_CRITICAL_EXT_FLAG;
        }
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl{};
        ssl.cbSize = sizeof(ssl);
        ssl.dwAuthType = AUTHTYPE_SERVER;
        base.pvExtraPolicyPara = &ssl;
        matches.emplace();
        for (std::size_t i = 0; i < targets.size(); ++i) {
            ssl.pwszServerName = targets[i].data();
            verdict = {};
            verdict.cbSize = sizeof(verdict);
            if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, path.get(), &base, &verdict)) {
                return win_error("CertVerifyCertificateChainPolicy(SSL)", errc::provider_failure);
            }
            if (!verdict.dwError) matches->push_back(i);
            else if (verdict.dwError != CERT_E_CN_NO_MATCH) {
                matches.reset();
                if (!result.native_status) {
                    result.native_status = verdict.dwError;
                    result.status = chain_status_flags::other;
                }
                break;
            }
        }
    }

    const auto& simple = *path->rgpChain[0];
    for (DWORD i = 0; i < simple.cElement; ++i) {
        const auto& entry = *simple.rgpElement[i];
        const auto& cert = *entry.pCertContext;
        auto der = std::as_bytes(std::span(cert.pbCertEncoded, cert.cbCertEncoded));
        // Exclusive roots cannot be combined with hRestrictedOther. Reject unsupplied issuers in custom mode.
        auto supplied = [&](const certificate& input) { return std::ranges::equal(input.raw_data(), der); };
        if (custom && i && !std::ranges::any_of(policy.extra_store, supplied) &&
            !std::ranges::any_of(policy.custom_trust_store, supplied)) {
            result.status = result.status | chain_status_flags::partial_chain;
            break;
        }
        auto copy = certificate_loader::load(backend::native(leaf).context, der);
        if (!copy) return std::unexpected(copy.error());
        auto errors = entry.TrustStatus.dwErrorStatus;
        result.elements.push_back({std::move(*copy), chain_status(errors), errors});
    }
    return result;
}

result<chain_result> windows_chain(const certificate& leaf, const chain_policy& policy, std::chrono::sys_seconds time)
{
    std::optional<std::vector<std::size_t>> unused;
    return build_chain(leaf, policy, time, {}, unused);
}

result<std::wstring> windows_server_name(std::string_view host)
{
    auto parsed = backend::normalize_tls_host(host);
    if (!parsed) return std::unexpected(parsed.error());
    return std::wstring(host.begin(), host.end());
}

result<chain_result> windows_peer_chain(const certificate& leaf, const chain_policy& policy,
    std::span<std::wstring> targets, std::optional<std::vector<std::size_t>>& matches)
{
    using namespace std::chrono;
    auto time = policy.verification_time.value_or(floor<seconds>(system_clock::now()));
    auto path = build_chain(leaf, policy, time, targets, matches);
    return backend::finish_chain(std::move(path), policy, time);
}

}
