module ssc.cms.backend;
import std;
import ssc.cms.der;

namespace ssc::cms::detail {

using namespace std::string_view_literals;
using der::matches;

static std::unexpected<error> invalid_signed(std::string_view operation)
{
    return std::unexpected(error{errc::invalid_signed_data, operation});
}

static std::optional<crypto::signature_scheme> signature_algorithm(byte_view encoded)
{
    using enum crypto::signature_scheme;
    asn1::reader algorithm(encoded);
    auto oid = algorithm.take();
    if (matches(oid, 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"sv) ||
        matches(oid, 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"sv)) {
        if (der::null_or_absent(algorithm)) return rsa_pkcs1_sha256;
    } else if (matches(oid, 6, "\x2a\x86\x48\xce\x3d\x04\x03\x02"sv)) {
        if (algorithm.empty()) return ecdsa_p256_sha256;
    } else if (matches(oid, 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a"sv)) {
        auto params = algorithm.take();
        if (!params || params->tag != 0x30 || !algorithm.empty()) return {};
        asn1::reader fields(params->value);
        if (der::sha256_and_mgf1(fields) && matches(fields.take(), 0xa2, "\x02\x01\x20"sv) &&
            fields.empty()) return rsa_pss_sha256;
    }
    return {};
}

static result<void> decode_signer(byte_view encoded, signed_data& message)
{
    auto signer = der::single(encoded, 0x30);
    if (!signer) return invalid_signed("CMS signer count");
    asn1::reader fields(signer->value);
    if (!matches(fields.take(), 2, "\x01"sv)) return invalid_signed("CMS SignerInfo version");
    auto id = fields.take();
    if (!id || id->tag != 0x30 || !der::issuer_serial(id->value, message.issuer, message.serial)) {
        return invalid_signed("CMS signer identifier");
    }
    if (!der::sha256(fields.take())) return std::unexpected(error{ssc::errc::not_supported, "CMS signer digest"});
    auto algorithm = fields.take();
    if (algorithm && algorithm->tag == 0xa0) {
        return std::unexpected(error{ssc::errc::not_supported, "CMS signed attributes"});
    }
    auto signature = fields.take();
    if (!algorithm || algorithm->tag != 0x30 || !signature || signature->tag != 4 ||
        signature->value.empty() || !fields.empty()) return invalid_signed("CMS SignerInfo");
    auto scheme = signature_algorithm(algorithm->value);
    if (!scheme) return std::unexpected(error{ssc::errc::not_supported, "CMS signature algorithm"});
    message.scheme = *scheme;
    message.signature = signature->value;
    return {};
}

result<signed_data> decode_signed(byte_view encoded)
{
    if (encoded.size() > max_envelope) return std::unexpected(error{ssc::errc::limit_exceeded, "CMS SignedData"});
    auto body = der::content_info(encoded, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"sv);
    if (!body) return invalid_signed("CMS SignedData");
    asn1::reader fields(body->value);
    if (!matches(fields.take(), 2, "\x01"sv)) return invalid_signed("CMS SignedData version");
    auto digests = fields.take();
    auto inner = fields.take();
    auto certs = fields.take();
    auto signers = fields.take();
    if (!digests || digests->tag != 0x31 || !inner || inner->tag != 0x30 || !certs || certs->tag != 0xa0 ||
        !signers || signers->tag != 0x31 || signers->value.empty() || !fields.empty()) {
        return invalid_signed("CMS SignedData fields");
    }
    if (!der::sha256(der::single(digests->value, 0x30))) {
        return std::unexpected(error{ssc::errc::not_supported, "CMS digest algorithms"});
    }
    signed_data message{};
    asn1::reader data(inner->value);
    if (!matches(data.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"sv)) return invalid_signed("CMS data type");
    if (!data.empty()) {
        auto wrapper = data.take();
        if (!wrapper || wrapper->tag != 0xa0 || !data.empty()) return invalid_signed("CMS attached content");
        auto content = der::single(wrapper->value, 4);
        if (!content) return invalid_signed("CMS content octets");
        if (content->value.size() > max_plaintext) return std::unexpected(error{ssc::errc::limit_exceeded, "CMS content"});
        message.content = content->value;
    }
    auto cert = der::single(certs->value, 0x30);
    if (!cert) return invalid_signed("CMS signer certificate");
    message.certificate = cert->encoded;
    auto status = decode_signer(signers->value, message);
    if (!status) return std::unexpected(status.error());
    return message;
}

}
