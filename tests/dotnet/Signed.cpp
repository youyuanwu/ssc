module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_signed(const provider_context& ctx, crypto::signature_scheme scheme, const certificate& expected)
{
    auto signer = self_signed(generate_key(ctx, scheme), scheme);
    send("self-signed", signer.raw_data());
    using namespace std::string_view_literals;
    auto data = std::as_bytes(std::span("SSC\0signed\r\nbinary\n"sv));
    for (auto mode : {cms::signature_mode::attached, cms::signature_mode::detached}) {
        auto name = mode == cms::signature_mode::attached ? "attached" : "detached";
        auto message = read_bytes(name);
        auto attached = mode == cms::signature_mode::attached;
        auto result = (attached ? cms::check_signature(ctx, message) :
            cms::check_detached_signature(ctx, message, data)).value();
        if (!result.signature_valid || result.scheme != scheme ||
            !std::ranges::equal(result.signer.raw_data(), expected.raw_data()) ||
            !std::ranges::equal(result.content, attached ? data : byte_view{})) {
            throw std::runtime_error("Unexpected .NET SignedData verification result");
        }
        send(name, cms::sign(data, signer, mode, scheme).value());
    }
    if (scheme == crypto::signature_scheme::rsa_pss_sha256) {
        for (auto reason : {"missing-certificate", "multiple-signers"}) {
            auto result = cms::check_signature(ctx, read_bytes(reason));
            if (result || result.error().code != cms::errc::invalid_signed_data) {
                throw std::runtime_error(std::format("Expected SignedData rejection: {}", reason));
            }
        }
    }
}
