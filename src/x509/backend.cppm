module;
#ifdef SSC_ENABLE_CNG
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#endif
#ifdef SSC_ENABLE_OPENSSL
#include <openssl/types.h>
#endif

export module ssc.x509.backend;
import std;
export import :types;

export namespace ssc::x509::detail {

// Borrowed until the owning certificate is released.
#ifdef SSC_ENABLE_OPENSSL
X509* openssl_handle(const certificate&);
result<bytes> openssl_subject(const subject_fields&);
result<bytes> openssl_self_sign(const issuance&);
result<store_ptr> openssl_memory(provider_context);
#endif
#ifdef SSC_ENABLE_CNG
PCCERT_CONTEXT windows_handle(const certificate&);
result<bytes> windows_pss_parameters();
result<bytes> windows_subject(const subject_fields&);
result<bytes> windows_self_sign(const issuance&);

struct close_store {
    void operator()(void* store) const noexcept;
};

using store_handle = std::unique_ptr<void, close_store>;
store_ptr adopt_system_store(provider_context ctx, store_handle store, open_mode mode);
result<store_ptr> windows_memory(provider_context);
result<store_ptr> windows_system(provider_context, store_name, store_location, open_mode);
#endif

inline const backend& backend_for(provider choice)
{
#ifdef SSC_ENABLE_CNG
    if (choice == provider::cng) return crypt32_backend;
#endif
#ifdef SSC_ENABLE_OPENSSL
    if (choice == provider::openssl) return openssl_backend;
#endif
    std::unreachable(); // Only called with a provider selected by provider_context.
}

}
