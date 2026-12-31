module ssc.x509.backend;
import std;
import ssc.native.openssl;
import ssc.x509.der;
import :openssl_names;

using namespace ssc::native::openssl;

namespace ssc::x509::detail {

using namespace openssl;

static bool incompatible_key(const X509_CRL* crl, const EVP_PKEY* key)
{
    int digest, required;
    if (!OBJ_find_sigid_algs(X509_CRL_get_signature_nid(crl), &digest, &required)) return false;
    auto actual = EVP_PKEY_get_base_id(key);
    if (required == EVP_PKEY_EC) return actual != EVP_PKEY_EC;
    if (required == EVP_PKEY_RSA_PSS) return actual != EVP_PKEY_RSA && actual != EVP_PKEY_RSA_PSS;
    if (required == EVP_PKEY_RSA) return actual != EVP_PKEY_RSA;
    return false;
}

struct openssl_crl_context final : crl_impl {
    using owner = std::unique_ptr<X509_CRL, decltype(&X509_CRL_free)>;
    openssl_crl_context(provider_context ctx, owner crl) : crl_impl(ctx), native(std::move(crl)) {}

    result<bool> verify_signature(const certificate& signer) const override
    {
        const bool marked = ERR_set_mark() == 1;
        auto key = X509_get0_pubkey(openssl_handle(signer));
        const bool incompatible = key && incompatible_key(native.get(), key);
        int verified = key && !incompatible ? X509_CRL_verify(native.get(), key) : -1;
        auto code = ERR_peek_last_error();
        if (marked) ERR_pop_to_mark();
        else ERR_clear_error();
        if (incompatible) return std::unexpected(error{crypto::key_errc::incompatible_key, "CRL signature"});
        if (verified < 0) {
            return std::unexpected(error{errc::provider_failure, key ? "X509_CRL_verify" : "X509_get0_pubkey",
                error_source::openssl, code});
        }
        return verified == 1;
    }

    owner native;
};

static result<void> crl_extensions(openssl_crl_context& crl, int count, auto get, revoked_certificate* entry = nullptr)
{
    std::vector<extension> extensions;
    for (int i = 0; i < count; ++i) {
        auto ext = get(i);
        auto id = oid(X509_EXTENSION_get_object(ext));
        if (!id) return std::unexpected(id.error());
        extensions.push_back({std::move(*id), X509_EXTENSION_get_critical(ext) != 0, contents(X509_EXTENSION_get_data(ext))});
    }
    return crl.read_extensions(extensions, entry);
}

static result<crl_ptr> decode_crl(provider_context ctx, byte_view input, crl_fields fields)
{
    auto native = decode<d2i_X509_CRL, X509_CRL_free>(input);
    if (!native) return failure("d2i_X509_CRL");
    auto list = native.get();
    auto revoked = X509_CRL_get_REVOKED(list);
    int count = revoked ? sk_X509_REVOKED_num(revoked) : 0;
    if (count != static_cast<int>(fields.entries.size())) return der::invalid("CRL entry count");
    auto issuer = read_name(X509_CRL_get_issuer(list));
    if (!issuer) return std::unexpected(issuer.error());
    auto updated = read_time(X509_CRL_get0_lastUpdate(list));
    if (!updated) return std::unexpected(updated.error());
    auto crl = std::make_shared<openssl_crl_context>(ctx, std::move(native));
    crl->issuer = std::move(*issuer);
    crl->this_update = *updated;
    if (fields.has_next_update) {
        auto next = X509_CRL_get0_nextUpdate(list);
        auto time = read_time(next);
        if (!time) return std::unexpected(time.error());
        crl->next_update = *time;
    }
    auto status = crl_extensions(*crl, X509_CRL_get_ext_count(list), [list](int i) { return X509_CRL_get_ext(list, i); });
    if (!status) return std::unexpected(status.error());
    for (int i = 0; i < count; ++i) {
        auto item = sk_X509_REVOKED_value(revoked, i);
        auto time = read_time(X509_REVOKED_get0_revocationDate(item));
        if (!time) return std::unexpected(time.error());
        fields.entries[i].revocation_time = *time;
        status = crl_extensions(*crl, X509_REVOKED_get_ext_count(item),
            [item](int j) { return X509_REVOKED_get_ext(item, j); }, &fields.entries[i]);
        if (!status) return std::unexpected(status.error());
    }
    crl->entries = std::move(fields.entries);
    crl->encoded.assign(input.begin(), input.end());
    return crl;
}

result<crl_ptr> openssl_crl(provider_context ctx, byte_view input, crl_fields fields)
{
    const bool marked = ERR_set_mark() == 1;
    auto crl = decode_crl(ctx, input, std::move(fields));
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    return crl;
}

}
