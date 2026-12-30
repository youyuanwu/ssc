export module ssc.x509.pkcs12;
import std;
export import ssc.x509;

export namespace ssc::x509::pkcs12 {

struct bags {
    std::vector<certificate> certificates;
    crypto::private_key key;
};

using verify_mac = result<void>(byte_view, std::string_view);
using write_pfx = result<secure_buffer>(const certificate&, const crypto::private_key&,
    std::span<const certificate>, std::string_view);

verify_mac openssl_verify_mac;
verify_mac windows_verify_mac;
write_pfx openssl_export;
write_pfx windows_export;

result<bags> read(const provider_context&, byte_view input, std::string_view password,
    const pkcs12_loader_limits&, crypto::key_export_policy);
result<void> check_export(const provider_context&, byte_view input, std::string_view password,
    std::span<const certificate> certificates);

inline std::unexpected<error> limit(std::string_view operation)
{
    return std::unexpected(error{errc::limit_exceeded, operation});
}

inline std::unexpected<error> integrity_failed()
{
    return std::unexpected(error{certificate_errc::pkcs12_integrity_failed, "PKCS#12 MAC"});
}

}
