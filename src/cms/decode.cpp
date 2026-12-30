module ssc.cms.backend;
import std;
import ssc.encoding.der;

namespace ssc::cms::detail {

using namespace std::string_view_literals;

static std::unexpected<error> invalid(std::string_view operation)
{
    return std::unexpected(error{errc::invalid_envelope, operation});
}

static bool matches(const std::optional<asn1::element>& item, unsigned tag, std::string_view value)
{
    return item && item->tag == tag && std::ranges::equal(item->value, std::as_bytes(std::span(value)));
}

static bool sha256(const std::optional<asn1::element>& item)
{
    if (!item || item->tag != 0x30) return false;
    asn1::reader algorithm(item->value);
    if (!matches(algorithm.take(), 6, "\x60\x86\x48\x01\x65\x03\x04\x02\x01"sv)) return false;
    // OpenSSL can omit the NULL parameters emitted by .NET.
    return algorithm.empty() || (matches(algorithm.take(), 5, {}) && algorithm.empty());
}

static bool oaep_sha256(byte_view encoded)
{
    asn1::reader algorithm(encoded);
    if (!matches(algorithm.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x07"sv)) return false;
    auto params = algorithm.take();
    if (!params || params->tag != 0x30 || !algorithm.empty()) return false;
    asn1::reader fields(params->value);
    auto hash = fields.take();
    auto mask = fields.take();
    // Both hashes must be explicit; the default pSource is the empty label.
    if (!hash || hash->tag != 0xa0 || !mask || mask->tag != 0xa1 || !fields.empty()) return false;
    asn1::reader digest(hash->value), mgf(mask->value);
    if (!sha256(digest.take()) || !digest.empty()) return false;
    auto id = mgf.take();
    if (!id || id->tag != 0x30 || !mgf.empty()) return false;
    asn1::reader parameters(id->value);
    return matches(parameters.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08"sv) &&
        sha256(parameters.take()) && parameters.empty();
}

static result<recipient> key_transport(byte_view encoded)
{
    asn1::reader fields(encoded);
    auto version = fields.take();
    auto id = fields.take();
    auto algorithm = fields.take();
    auto encrypted = fields.take();
    if (!id || !algorithm || algorithm->tag != 0x30 || !encrypted || encrypted->tag != 4 ||
        !fields.empty()) return invalid("CMS KeyTransRecipientInfo");
    if (!oaep_sha256(algorithm->value)) return std::unexpected(error{ssc::errc::not_supported, "CMS RSA-OAEP profile"});
    const auto size = encrypted->value.size();
    if (size != 256 && size != 384 && size != 512) return invalid("CMS encrypted key size");
    recipient result{};
    result.encrypted_key = encrypted->value;
    if (id->tag == 0x80 && matches(version, 2, "\x02"sv)) {
        if (id->value.empty() || id->value.size() > max_identifier) return invalid("CMS subject key identifier");
        result.ski = id->value;
    } else if (id->tag == 0x30 && matches(version, 2, "\x00"sv)) {
        asn1::reader name(id->value);
        auto issuer = name.take();
        auto serial = name.take();
        if (!issuer || issuer->tag != 0x30 || issuer->encoded.size() > max_identifier ||
            !serial || serial->tag != 2 || serial->value.empty() || serial->value.size() > max_identifier ||
            serial->value.front() >= std::byte{0x80} || !name.empty()) return invalid("CMS issuer and serial");
        if (serial->value.size() > 1 && serial->value.front() == std::byte{} && serial->value[1] < std::byte{0x80}) {
            return invalid("CMS serial padding");
        }
        result.issuer = issuer->encoded;
        result.serial = serial->value;
    } else {
        return invalid("CMS recipient identifier");
    }
    return result;
}

result<envelope> decode(byte_view encoded)
{
    if (encoded.size() > max_envelope) return std::unexpected(error{ssc::errc::limit_exceeded, "CMS envelope"});
    asn1::reader input(encoded);
    auto sequence = input.take();
    if (!sequence || sequence->tag != 0x30 || !input.empty()) return invalid("CMS framing");
    asn1::reader info(sequence->value);
    if (!matches(info.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03"sv)) return invalid("CMS EnvelopedData");
    auto wrapper = info.take();
    if (!wrapper || wrapper->tag != 0xa0 || !info.empty()) return invalid("CMS content");
    asn1::reader content(wrapper->value);
    auto body = content.take();
    if (!body || body->tag != 0x30 || !content.empty()) return invalid("CMS EnvelopedData");
    asn1::reader fields(body->value);
    auto version = fields.take();
    auto recipients = fields.take();
    auto encrypted = fields.take();
    if (!recipients || recipients->tag != 0x31 || recipients->value.empty() ||
        !encrypted || encrypted->tag != 0x30 || !fields.empty()) return invalid("CMS envelope fields");

    envelope result;
    bool uses_ski = false;
    asn1::reader entries(recipients->value);
    while (!entries.empty()) {
        if (result.recipients.size() == max_recipients) {
            return std::unexpected(error{ssc::errc::limit_exceeded, "CMS recipients"});
        }
        auto item = entries.take();
        if (!item || item->tag != 0x30) return invalid("CMS recipient");
        auto entry = key_transport(item->value);
        if (!entry) return std::unexpected(entry.error());
        uses_ski |= !entry->ski.empty();
        result.recipients.push_back(*entry);
    }
    if (!matches(version, 2, uses_ski ? "\x02"sv : "\x00"sv)) return invalid("CMS version");

    asn1::reader data(encrypted->value);
    if (!matches(data.take(), 6, "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"sv)) return invalid("CMS data type");
    auto algorithm = data.take();
    auto payload = data.take();
    if (!algorithm || algorithm->tag != 0x30 || !payload || payload->tag != 0x80 ||
        payload->value.size() % 16 || !data.empty()) return invalid("CMS encrypted content");
    if (payload->value.size() > max_plaintext + 16) {
        return std::unexpected(error{ssc::errc::limit_exceeded, "CMS ciphertext"});
    }
    asn1::reader cipher(algorithm->value);
    if (!matches(cipher.take(), 6, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a"sv)) {
        return std::unexpected(error{ssc::errc::not_supported, "CMS content encryption"});
    }
    auto iv = cipher.take();
    if (!iv || iv->tag != 4 || iv->value.size() != 16 || !cipher.empty()) return invalid("CMS AES IV");
    result.iv = iv->value;
    result.ciphertext = payload->value;
    return result;
}

}
