module ssc.x509.pkcs12;
import std;
import ssc.native.openssl;
import ssc.crypto.openssl;
import ssc.x509.backend;

using namespace ssc::native::openssl;

namespace ssc::x509::pkcs12 {

using pfx_owner = std::unique_ptr<PKCS12, decltype(&PKCS12_free)>;

static std::unexpected<error> failure(std::string_view operation)
{
    return std::unexpected(error{errc::provider_failure, operation, error_source::openssl, ERR_peek_last_error()});
}

static result<void> validate_utf8(std::string_view text)
{
    // OpenSSL otherwise falls back to a single-byte encoding on invalid UTF-8.
    while (!text.empty()) {
        unsigned long code = 0;
        int count = UTF8_getc(reinterpret_cast<const unsigned char*>(text.data()), static_cast<int>(text.size()), &code);
        if (count <= 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
            return std::unexpected(error{errc::invalid_argument, "PKCS#12 password UTF-8"});
        }
        text.remove_prefix(count);
    }
    return {};
}

static result<void> verify(PKCS12* pfx, const char* password, int length)
{
    // A MAC mismatch returns zero without raising an error. A failed derivation raises one.
    auto previous = ERR_peek_last_error();
    const bool marked = ERR_set_mark() == 1;
    int status = PKCS12_verify_mac(pfx, password, length);
    auto code = ERR_peek_last_error();
    if (marked) ERR_pop_to_mark();
    else ERR_clear_error();
    if (status != 1) {
        if (code && code != previous) {
            return std::unexpected(error{errc::provider_failure, "PKCS12_verify_mac", error_source::openssl, code});
        }
        return integrity_failed();
    }
    return {};
}

result<void> openssl_verify_mac(byte_view input, std::string_view password)
{
    if (auto status = validate_utf8(password); !status) return status;
    auto cursor = reinterpret_cast<const unsigned char*>(input.data());
    auto end = cursor + input.size();
    pfx_owner pfx(d2i_PKCS12(nullptr, &cursor, static_cast<long>(input.size())), PKCS12_free);
    if (!pfx || cursor != end) return failure("d2i_PKCS12");
    auto status = verify(pfx.get(), password.empty() ? "" : password.data(), static_cast<int>(password.size()));
    // Like .NET and Crypt32, try the null encoding only on an empty-password MAC mismatch.
    if (password.empty() && !status && status.error().code == certificate_errc::pkcs12_integrity_failed) {
        return verify(pfx.get(), nullptr, 0);
    }
    return status;
}

result<secure_buffer> openssl_export(const certificate& identity, const crypto::private_key& key,
    std::span<const certificate> extra, std::string_view password)
{
    if (auto status = validate_utf8(password); !status) return std::unexpected(status.error());
    std::unique_ptr<X509_stack, decltype(&sk_X509_free)> chain(sk_X509_new_null(), sk_X509_free);
    if (!chain) return failure("sk_X509_new_null");
    for (const auto& cert : extra) {
        if (!sk_X509_push(chain.get(), detail::openssl_handle(cert))) return failure("sk_X509_push");
    }
    secure_buffer terminated(password.size() + 1);
    std::ranges::copy(std::as_bytes(std::span(password)), terminated.bytes().begin());
    auto text = reinterpret_cast<const char*>(terminated.bytes().data());
    pfx_owner pfx(PKCS12_create(text, nullptr, crypto::detail::openssl_handle(key), detail::openssl_handle(identity),
        chain.get(), NID_aes_256_cbc, NID_aes_256_cbc, 100'000, 100'000, 0), PKCS12_free);
    if (!pfx) return failure("PKCS12_create");
    int size = i2d_PKCS12(pfx.get(), nullptr);
    if (size <= 0) return failure("i2d_PKCS12");
    if (static_cast<std::size_t>(size) > pkcs12_loader_limits{}.max_input_bytes) return limit("PKCS#12 output");
    secure_buffer output(size);
    auto cursor = reinterpret_cast<unsigned char*>(output.bytes().data());
    if (i2d_PKCS12(pfx.get(), &cursor) != size) return failure("i2d_PKCS12");
    return output;
}

}
