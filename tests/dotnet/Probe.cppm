module;
#ifdef TEST_OPENSSL
#include <openssl/err.h>
#endif

export module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

export void check_certificates(const provider_context&, std::span<char*> paths, bool exchanging);
export void check_stores(const provider_context&);
export void check_chains(const provider_context&, bool revocation = false);
export void check_hostnames(const provider_context&);
export void check_crls(const provider_context&);
export void check_discovery(const provider_context&);
export void check_tls(const provider_context&);
#ifdef TEST_OPENSSL_TLS
void check_tls_handshakes(const provider_context&);
#endif
#ifdef TEST_WINDOWS_TLS
export void check_windows_tls(const provider_context&);
#endif
export void check_windows_keys(const provider_context&, std::string_view profile);
#ifdef TEST_CNG
export void check_windows_identities(const provider_context&, std::string_view profile);
#endif
export void check_enveloped(const provider_context&);
export void check_signatures(const provider_context&, crypto::signature_scheme, std::string_view issuer_pem);
export void check_signed(const provider_context&, crypto::signature_scheme, const certificate& issuer);
export void check_pkcs12(const provider_context&, crypto::signature_scheme, const certificate& issuer);

std::string fingerprints(const certificate_collection&, bool sort = true);
crypto::private_key generate_key(const provider_context&, crypto::signature_scheme);
certificate issue_leaf(const provider_context&, crypto::signature_scheme);
certificate self_signed(const crypto::private_key&, crypto::signature_scheme);
certificate persisted_certificate(const crypto::private_key&, crypto::signature_scheme);
void check_persisted_cms(const provider_context&, const certificate& identity, byte_view message);

template<class Operation>
auto check_error_queue([[maybe_unused]] const provider_context& ctx, Operation operation)
{
#ifdef TEST_OPENSSL
    if (ctx.selected_provider() == provider::openssl) {
        ERR_raise(ERR_LIB_USER, 42);
        auto expected = ERR_peek_last_error();
        auto result = operation();
        if (!expected || ERR_get_error() != expected || ERR_peek_error() != 0) {
            throw std::runtime_error("Operation changed the caller's OpenSSL error queue");
        }
        return result;
    }
#endif
    return operation();
}

export std::string read_text(std::string_view name)
{
    std::cout << '?' << name << std::endl;
    std::string value;
    if (!std::getline(std::cin, value, '\0') || std::cin.eof()) {
        throw std::runtime_error(std::format("Incomplete .NET field: {}", name));
    }
    return value;
}

secure_buffer read_key(std::string_view name)
{
    std::cout << '?' << name << std::endl;
    secure_buffer input(32769);
    if (!std::cin.getline(reinterpret_cast<char*>(input.bytes().data()), 32769, '\0') ||
        std::cin.eof() || std::cin.gcount() <= 1) {
        throw std::runtime_error(std::format("Expected disposable .NET test key: {}", name));
    }
    input.resize(static_cast<std::size_t>(std::cin.gcount() - 1));
    return input;
}

std::string_view pem_text(const secure_buffer& input)
{
    return {reinterpret_cast<const char*>(input.bytes().data()), input.bytes().size()};
}

bytes read_bytes(std::string_view name)
{
    auto text = read_text(name);
    std::string_view hex = text;
    if (hex.size() % 2) throw std::runtime_error(std::format("Invalid hex length: {}", name));
    bytes value;
    value.reserve(hex.size() / 2);
    while (!hex.empty()) {
        unsigned n;
        auto [end, ec] = std::from_chars(hex.data(), hex.data() + 2, n, 16);
        if (ec != std::errc{} || end != hex.data() + 2) {
            throw std::runtime_error(std::format("Invalid hex: {}", name));
        }
        value.push_back(static_cast<std::byte>(n));
        hex.remove_prefix(2);
    }
    return value;
}

void read_store(const provider_context& ctx, std::string_view field, certificate_collection& store)
{
    for (;;) {
        auto der = read_bytes(field);
        if (der.empty()) return;
        (void)store.add(certificate_loader::load(ctx, der).value()).value();
    }
}

void send(std::string_view name, byte_view value)
{
    std::cout << name << '=' << crypto::to_hex(value) << std::endl;
}
