module ssc.x509.backend;
import std;
import ssc.native.openssl;
import ssc.x509.der;
import :openssl_names;
import :openssl_extensions;
import :openssl_trust;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

chain_status_flags openssl_chain_status(int code)
{
    using enum chain_status_flags;
    switch (code) {
    case X509_V_OK: return none;
    case X509_V_ERR_CERT_NOT_YET_VALID:
    case X509_V_ERR_CERT_HAS_EXPIRED: return not_time_valid;
    case X509_V_ERR_CERT_REVOKED: return revoked;
    case X509_V_ERR_CERT_REJECTED: return explicit_distrust;
    case X509_V_ERR_CA_MD_TOO_WEAK: return has_weak_signature;
    case X509_V_ERR_CERT_SIGNATURE_FAILURE: return not_signature_valid;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: return partial_chain;
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_CERT_UNTRUSTED: return untrusted_root;
    case X509_V_ERR_INVALID_EXTENSION: return invalid_extension;
    case X509_V_ERR_INVALID_CA:
    case X509_V_ERR_PATH_LENGTH_EXCEEDED:
    case X509_V_ERR_KEYUSAGE_NO_CERTSIGN: return invalid_basic_constraints;
    case X509_V_ERR_INVALID_PURPOSE: return not_valid_for_usage;
    case X509_V_ERR_UNHANDLED_CRITICAL_EXTENSION: return has_not_supported_critical_extension;
    default: return other;
    }
}

static result<bool> permits_application(const certificate& cert, std::span<const std::string> requested)
{
    // Microsoft Application Policies takes precedence over EKU, including an empty list.
    auto found = cert.find_extension("1.3.6.1.4.1.311.21.10");
    if (!found) return std::unexpected(found.error());
    const bool application = found->has_value();
    if (!application) {
        found = cert.find_extension(enhanced_key_usage::oid);
        if (!found) return std::unexpected(found.error());
        if (!*found) return true;
    }
    const auto& entry = **found;
    const auto limits = backend::native(cert).limits;
    enhanced_key_usage usage;
    if (application) {
        if (auto status = openssl::policy_encoding(entry, limits, &usage); !status) return std::unexpected(status.error());
    } else {
        if (auto status = der::check(entry.value, limits); !status) return std::unexpected(status.error());
        if (auto status = openssl::purposes(entry.value, usage); !status) return std::unexpected(status.error());
    }
    auto allows = [&](std::string_view id) { return std::ranges::contains(usage.purposes, id); };
    return allows(enhanced_key_usage::any) || std::ranges::all_of(requested, allows);
}

static result<void> check_issuance_encoding(const certificate& cert)
{
    for (auto id : {"2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"}) {
        auto found = cert.find_extension(id);
        if (!found) return std::unexpected(found.error());
        if (*found) {
            auto status = openssl::policy_encoding(**found, backend::native(cert).limits);
            if (!status) return status;
        }
    }
    return {};
}

static result<void> check_application_policy(chain_result& path, std::span<const std::string> requested)
{
    // As in .NET's Unix chain processor, an issuer's restriction applies to every descendant.
    bool denied = false;
    for (auto& element : path.elements | std::views::reverse) {
        const bool marked = ERR_set_mark() == 1;
        auto encoding = check_issuance_encoding(element.cert);
        auto allowed = permits_application(element.cert, requested);
        if (marked) ERR_pop_to_mark();
        else ERR_clear_error();
        auto malformed = [](const error& e) {
            return e.code == certificate_errc::invalid_encoding || e.code == certificate_errc::duplicate_extension;
        };
        if (!encoding && !malformed(encoding.error())) return std::unexpected(encoding.error());
        if (!allowed && !malformed(allowed.error())) return std::unexpected(allowed.error());
        if (!encoding || !allowed) {
            element.status = element.status | chain_status_flags::invalid_extension |
                chain_status_flags::invalid_policy_constraints;
        }
        if (allowed && !*allowed) denied = true;
        if (denied) element.status = element.status | chain_status_flags::not_valid_for_usage;
    }
    return {};
}

static result<bool> add_root(X509_STORE* roots, X509* cert)
{
    auto subject = openssl::name_der(X509_get_subject_name(cert));
    if (!subject) return std::unexpected(subject.error());
    auto issuer = openssl::name_der(X509_get_issuer_name(cert));
    if (!issuer) return std::unexpected(issuer.error());
    if (!std::ranges::equal(*subject, *issuer)) return false;
    if (X509_STORE_add_cert(roots, cert) != 1) return openssl::failure("X509_STORE_add_cert", errc::provider_failure);
    return true;
}

result<void> openssl_load_peer_trust(X509_STORE* roots, X509_stack* issuers,
    const std::optional<certificate_collection>& trust, bytes& system_trust)
{
    auto add = [&](X509* cert) -> result<void> {
        auto added = add_root(roots, cert);
        if (!added) return std::unexpected(added.error());
        if (*added) return {};
        // The TLS context outlives the temporary system collection. Keep
        // non-roots off the trusted store even if a connection enables partial chains.
        if (X509_up_ref(cert) != 1) return openssl::failure("X509_up_ref", errc::provider_failure);
        if (sk_X509_push(issuers, cert) <= 0) {
            X509_free(cert);
            return openssl::failure("sk_X509_push", errc::provider_failure);
        }
        return {};
    };
    if (trust) {
        for (const auto& cert : *trust) {
            auto native = openssl_handle(cert);
            if (!native) return std::unexpected(error{errc::provider_mismatch, "OpenSSL trust certificate"});
            if (auto status = add(native); !status) return status;
        }
    } else {
        auto system = openssl::system_certificates();
        if (!system) return std::unexpected(system.error());
        // The SSL_CTX captures system trust at preparation time, including non-root issuers.
        system_trust.reserve(system->size() * 32);
        for (const auto& cert : *system) {
            if (auto status = add(cert.get()); !status) return status;
            std::array<unsigned char, EVP_MAX_MD_SIZE> digest;
            unsigned size = 0;
            if (X509_digest(cert.get(), EVP_sha256(), digest.data(), &size) != 1 || size != 32) {
                return openssl::failure("X509_digest(system trust)", errc::provider_failure);
            }
            auto id = std::as_bytes(std::span(digest).first(size));
            system_trust.insert(system_trust.end(), id.begin(), id.end());
        }
    }
    return {};
}

// Snapshot the provider's actual path. TLS must not start another path search.
static result<chain_result> read_path(X509_STORE_CTX* ctx, const provider_context& provider,
    const std::unordered_map<X509*, const certificate*>& inputs, bool allow_native)
{
    auto path = X509_STORE_CTX_get0_chain(ctx);
    const int count = sk_X509_num(path);
    const int depth = X509_STORE_CTX_get_error_depth(ctx);
    const int code = X509_STORE_CTX_get_error(ctx);
    if (count <= 0) return openssl::failure("X509_STORE_CTX_get0_chain", errc::provider_failure);
    chain_result result;
    result.native_status = static_cast<std::uint32_t>(code);
    result.status = openssl_chain_status(code);
    for (int i = 0; i < count; ++i) {
        auto cert = sk_X509_value(path, i);
        auto found = inputs.find(cert);
        if (found != inputs.end()) {
            result.elements.push_back({backend::public_copy(*found->second)});
        } else {
            if (!allow_native || !cert) return openssl::failure("unexpected chain certificate", errc::provider_failure);
            auto der = openssl::encode_der<i2d_X509>(cert);
            if (!der) return std::unexpected(der.error());
            auto copy = certificate_loader::load(provider, *der);
            if (!copy) return std::unexpected(copy.error());
            result.elements.push_back({std::move(*copy)});
        }
        if (i == depth) {
            auto& element = result.elements.back();
            element.status = result.status;
            element.native_status = result.native_status;
        }
    }
    return result;
}

result<chain_result> openssl_peer_chain(X509_STORE_CTX* ctx, const provider_context& provider,
    const chain_policy& policy, std::chrono::sys_seconds time, std::span<const openssl_chain_error> errors)
{
    auto path = read_path(ctx, provider, {}, true);
    if (!path) return path;
    for (const auto& [depth, code] : errors) {
        if (depth < 0 || static_cast<std::size_t>(depth) >= path->elements.size()) {
            return openssl::failure("X509_STORE_CTX_get_error_depth", errc::provider_failure);
        }
        auto& element = path->elements[depth];
        if (!element.native_status) element.native_status = code;
        element.status = element.status | openssl_chain_status(code);
    }
    auto status = check_application_policy(*path, policy.application_policy);
    if (!status) return std::unexpected(status.error());
    return backend::finish_chain(std::move(path), policy, time);
}

result<chain_result> openssl_chain(const certificate& leaf, const chain_policy& policy, std::chrono::sys_seconds time)
{
    using openssl::failure;
    // Some OpenSSL builds use the Windows CRT's narrower calendar range.
    const std::time_t at = time.time_since_epoch().count();
    std::tm calendar{};
    if (!OPENSSL_gmtime(&at, &calendar)) {
        return std::unexpected(error{errc::not_supported, "chain verification time", error_source::openssl});
    }
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> roots(X509_STORE_new(), X509_STORE_free);
    if (!roots) return failure("X509_STORE_new", errc::provider_failure);
    const bool system = policy.trust_mode == chain_trust_mode::system;
    std::vector<openssl::trust_certificate> system_certs;
    std::unique_ptr<X509_stack, decltype(&sk_X509_free)> extra(sk_X509_new_null(), sk_X509_free);
    if (!extra) return failure("sk_X509_new_null", errc::provider_failure);
    auto add = [&](X509* cert, bool trust_candidate) -> result<void> {
        // OpenSSL stops searching the untrusted stack at the first trusted
        // issuer. Keep non-self-issued CAs on that stack in both modes.
        if (trust_candidate) {
            auto added = add_root(roots.get(), cert);
            if (!added) return std::unexpected(added.error());
            if (*added) return {};
        }
        if (sk_X509_push(extra.get(), cert) <= 0) return failure("sk_X509_push", errc::provider_failure);
        return {};
    };
    if (system) {
        auto loaded = openssl::system_certificates();
        if (!loaded) return std::unexpected(loaded.error());
        system_certs = std::move(*loaded);
        for (const auto& cert : system_certs) {
            if (auto status = add(cert.get(), true); !status) return std::unexpected(status.error());
        }
    }
    std::unordered_map<X509*, const certificate*> inputs{{openssl_handle(leaf), &leaf}};
    for (auto store : {&policy.custom_trust_store, &policy.extra_store}) {
        for (const auto& input : *store) {
            auto cert = openssl_handle(input);
            auto status = add(cert, store == &policy.custom_trust_store);
            if (!status) return std::unexpected(status.error());
            inputs.emplace(cert, &input);
        }
    }
    std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    if (!ctx || X509_STORE_CTX_init(ctx.get(), roots.get(), openssl_handle(leaf), extra.get()) != 1) {
        return failure("X509_STORE_CTX_init", errc::provider_failure);
    }
    X509_STORE_CTX_set_time(ctx.get(), 0, at);
    const bool marked = ERR_set_mark() == 1;
    const int verified = X509_verify_cert(ctx.get());
    const int code = X509_STORE_CTX_get_error(ctx.get());
    const auto native = ERR_peek_last_error();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    if (verified < 0 || (verified == 1) != (code == X509_V_OK) || code == X509_V_ERR_UNSPECIFIED ||
        code == X509_V_ERR_OUT_OF_MEM || code == X509_V_ERR_INVALID_CALL || code == X509_V_ERR_STORE_LOOKUP) {
        return std::unexpected(error{errc::provider_failure, "X509_verify_cert", error_source::openssl, native});
    }

    auto result = read_path(ctx.get(), backend::native(leaf).context, inputs, system);
    if (!result) return result;
    auto status = check_application_policy(*result, policy.application_policy);
    if (!status) return std::unexpected(status.error());
    return result;
}

}
