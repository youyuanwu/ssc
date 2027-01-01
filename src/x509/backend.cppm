export module ssc.x509.backend;
import std;
export import :types;
#ifdef SSC_ENABLE_CNG
import ssc.native.windows;
#endif
#ifdef SSC_ENABLE_OPENSSL
import ssc.native.openssl;
#endif

export namespace ssc::x509::detail {

// Borrowed until the owning certificate is released.
#ifdef SSC_ENABLE_OPENSSL
native::openssl::X509* openssl_handle(const certificate&);
bool openssl_valid_utf8(std::string_view text);
result<bytes> openssl_subject(const subject_fields&);
result<bytes> openssl_self_sign(const issuance&);
result<bytes> openssl_sign_crl(const crl_issuance&);
result<chain_result> openssl_chain(const certificate&, const chain_policy&, std::chrono::sys_seconds);
struct openssl_chain_error {
    int depth;
    int code;
};
chain_status_flags openssl_chain_status(int code);
result<chain_result> openssl_peer_chain(native::openssl::X509_STORE_CTX*, const provider_context&,
    const chain_policy&, std::chrono::sys_seconds, std::span<const openssl_chain_error>);
result<void> openssl_load_peer_trust(native::openssl::X509_STORE* roots, native::openssl::X509_stack* issuers,
    const std::optional<certificate_collection>& trust, bytes& system_trust);
result<crl_ptr> openssl_crl(provider_context, byte_view, crl_fields);
result<store_ptr> openssl_memory(provider_context);
#endif
#ifdef SSC_ENABLE_CNG
native::windows::PCCERT_CONTEXT windows_handle(const certificate&);
result<bytes> windows_pss_parameters();
result<bytes> windows_subject(const subject_fields&);
result<bytes> windows_self_sign(const issuance&);
result<bytes> windows_sign_crl(const crl_issuance&);
result<chain_result> windows_chain(const certificate&, const chain_policy&, std::chrono::sys_seconds);
result<std::wstring> windows_server_name(std::string_view host);
result<chain_result> windows_peer_chain(const certificate&, const chain_policy&, std::span<std::wstring> targets,
    std::optional<std::vector<std::size_t>>& matches);
result<crl_ptr> windows_crl(provider_context, byte_view, crl_fields);

struct close_store {
    void operator()(void* store) const noexcept;
};

using store_handle = std::unique_ptr<void, close_store>;
result<certificate> windows_stage_identity(const certificate& identity, std::wstring& container, bool machine);
store_ptr adopt_system_store(provider_context ctx, store_handle store, store_location location, open_mode mode);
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
