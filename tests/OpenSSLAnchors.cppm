module;
#include <openssl/x509_vfy.h>
#include <openssl/x509.h>

export module ssc.tests.openssl_anchors;
import std;
import ssc.x509;

namespace ssc::tests {

// Equal-subject store entries need not retain insertion order. Verify the
// same DER directly with the linked OpenSSL, independently of SSC's path.
export bool openssl_trusts_anchor(const x509::certificate& leaf, const x509::chain_policy& policy)
{
    auto decode = [](const x509::certificate& cert) {
        auto der = cert.raw_data();
        auto cursor = reinterpret_cast<const unsigned char*>(der.data());
        std::unique_ptr<X509, decltype(&X509_free)> decoded(
            d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
        if (!decoded) throw std::runtime_error("OpenSSL rollover certificate decoding");
        return decoded;
    };
    std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)> store(X509_STORE_new(), X509_STORE_free);
    if (!store) throw std::runtime_error("OpenSSL rollover store creation");
    for (const auto& anchor : policy.custom_trust_store) {
        auto cert = decode(anchor);
        if (X509_STORE_add_cert(store.get(), cert.get()) != 1)
            throw std::runtime_error("OpenSSL rollover anchor insertion");
    }
    auto target = decode(leaf);
    std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
    if (!ctx || X509_STORE_CTX_init(ctx.get(), store.get(), target.get(), nullptr) != 1)
        throw std::runtime_error("OpenSSL rollover verification setup");
    if (policy.verification_time)
        X509_STORE_CTX_set_time(ctx.get(), 0, std::chrono::system_clock::to_time_t(*policy.verification_time));
    const int verified = X509_verify_cert(ctx.get());
    const int error = X509_STORE_CTX_get_error(ctx.get());
    if (verified == 1 && error == X509_V_OK) return true;
    if (verified == 0 && error == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT) return false;
    throw std::runtime_error(std::format("Unexpected OpenSSL rollover result: {}/{}", verified, error));
}

}
