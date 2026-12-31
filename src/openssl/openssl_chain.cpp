module ssc.x509.backend;
import std;
import ssc.native.openssl;
import :openssl_names;
import :openssl_trust;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

static chain_status_flags chain_status(int code)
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
            auto subject = openssl::name_der(X509_get_subject_name(cert));
            if (!subject) return std::unexpected(subject.error());
            auto issuer = openssl::name_der(X509_get_issuer_name(cert));
            if (!issuer) return std::unexpected(issuer.error());
            if (std::ranges::equal(*subject, *issuer)) {
                if (X509_STORE_add_cert(roots.get(), cert) != 1) return failure("X509_STORE_add_cert", errc::provider_failure);
                return {};
            }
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

    auto path = X509_STORE_CTX_get0_chain(ctx.get());
    const int count = sk_X509_num(path);
    const int depth = X509_STORE_CTX_get_error_depth(ctx.get());
    if (count <= 0) return failure("X509_STORE_CTX_get0_chain", errc::provider_failure);
    chain_result result;
    result.native_status = static_cast<std::uint32_t>(code);
    result.status = chain_status(code);
    for (int i = 0; i < count; ++i) {
        auto cert = sk_X509_value(path, i);
        auto found = inputs.find(cert);
        if (found != inputs.end()) {
            result.elements.push_back({backend::public_copy(*found->second)});
        } else {
            if (!system || !cert) return failure("unexpected chain certificate", errc::provider_failure);
            auto der = openssl::encode_der<i2d_X509>(cert);
            if (!der) return std::unexpected(der.error());
            auto copy = certificate_loader::load(backend::native(leaf).context, *der);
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

}
