#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;
#else
#include <ssc/x509.hpp>
#include "der.hpp"
#include "x509_backend.hpp"
#include <algorithm>
#endif

#include "base64.hpp"
#include "certificate_file.hpp"
#include "private_key.hpp"
#include "public_key.hpp"

namespace ssc::x509 {

using der::invalid;

std::error_code make_error_code(certificate_errc code) noexcept
{
    struct category final : std::error_category {
        const char* name() const noexcept override { return "ssc.x509.certificate"; }
        std::string message(int value) const override
        {
            switch (static_cast<certificate_errc>(value)) {
            case certificate_errc::invalid_encoding: return "Invalid certificate encoding";
            case certificate_errc::invalid_extension: return "Invalid certificate extension";
            case certificate_errc::duplicate_extension: return "Duplicate certificate extension";
            }
            return "Unknown SSC certificate error";
        }
    };
    static const category instance;
    return {static_cast<int>(code), instance};
}

static constexpr std::string_view begin_pem = "-----BEGIN CERTIFICATE-----";
static constexpr std::string_view end_pem = "-----END CERTIFICATE-----";
using crypto::detail::whitespace;
using crypto::detail::decoded_size;

static result<bytes> decode_certificate_base64(provider choice, std::string_view body, std::size_t size)
{
    bytes output(size + 2);
    auto status = crypto::detail::decode_base64(choice, body, output, size);
    if (!status) return std::unexpected(status.error());
    output.resize(size);
    return output;
}

static result<bytes> decode_pem(provider choice, std::string_view text, std::size_t maximum,
    std::string_view begin = begin_pem, std::string_view end = end_pem)
{
    auto line = [&] {
        auto pos = text.find('\n');
        auto part = text.substr(0, pos);
        if (pos != text.npos && part.ends_with('\r')) part.remove_suffix(1);
        text.remove_prefix(pos == text.npos ? text.size() : pos + 1);
        return part;
    };
    while (text.starts_with('\n') || text.starts_with("\r\n")) line();
    if (line() != begin) return invalid("PEM header");
    const auto content = text;
    while (!text.empty()) {
        const auto offset = content.size() - text.size();
        auto part = line();
        if (part == end) {
            if (text.find_first_not_of(whitespace) != text.npos) return invalid("PEM ending");
            auto body = content.substr(0, offset);
            auto size = decoded_size(body);
            if (!size || !*size) return invalid("PEM base64");
            if (*size > maximum) return std::unexpected(error{errc::limit_exceeded, "DER size"});
            return decode_certificate_base64(choice, body, *size);
        }
        if (part.find_first_of(whitespace) != part.npos) return invalid("PEM base64");
    }
    return invalid("PEM footer");
}

static bool valid_limits(const certificate_limits& limits)
{
    constexpr certificate_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_der_bytes <= defaults.max_der_bytes &&
        limits.max_depth <= defaults.max_depth && limits.max_elements <= defaults.max_elements;
}

static result<void> check_collection_input(byte_view input, const certificate_collection_limits& limits)
{
    constexpr certificate_collection_limits defaults;
    if (limits.max_input_bytes > defaults.max_input_bytes || limits.max_certificates > defaults.max_certificates ||
        !valid_limits(limits.per_certificate)) {
        return std::unexpected(error{errc::invalid_argument, "certificate collection limits"});
    }
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate collection input"});
    }
    return {};
}

result<certificate> certificate_loader::load(const provider_context& ctx, byte_view input,
    certificate_limits limits)
{
    if (!valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate input"});
    }
    if (input.empty()) return invalid("empty certificate");
    if (input.front() == std::byte{0x30}) {
        return load_der(ctx, input, limits);
    }
    auto decoded = decode_pem(ctx.selected_provider(),
        {reinterpret_cast<const char*>(input.data()), input.size()}, limits.max_der_bytes);
    if (!decoded) return std::unexpected(decoded.error());
    return load_der(ctx, *decoded, limits, &*decoded);
}

result<certificate> certificate_loader::load_der(const provider_context& ctx, byte_view input,
    certificate_limits limits, bytes* storage)
{
    auto checked = der::check(input, limits);
    if (!checked) return std::unexpected(checked.error());
    auto impl = detail::backend_for(ctx.selected_provider()).load(ctx, limits, input, storage);
    if (!impl) return std::unexpected(impl.error());
    return certificate(std::move(*impl));
}

result<certificate> certificate_loader::load(byte_view input, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load(*ctx, input, limits);
}

static result<std::filesystem::path> absolute_file(const std::filesystem::path& path)
{
    if (path.empty() || path.native().contains(std::filesystem::path::value_type{})) {
        return std::unexpected(error{errc::invalid_argument, "certificate file path"});
    }
    std::error_code ec;
    auto absolute = std::filesystem::absolute(path, ec);
    if (ec) return std::unexpected(error{errc::io_error, "resolve certificate file"});
    return absolute;
}

result<certificate> certificate_loader::load_file(const provider_context& ctx,
    const std::filesystem::path& path, certificate_limits limits)
{
    if (!valid_limits(limits)) {
        return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    }
    auto source = absolute_file(path);
    if (!source) return std::unexpected(source.error());
    auto input = detail::read_certificate_file<bytes>(*source, limits.max_input_bytes);
    if (!input) return std::unexpected(input.error());
    auto content = detail::pem_file_content(*input);
    const bool der = !content.empty() && content.front() == std::byte{0x30};
    if (der && content.size() != input->size()) return invalid("BOM before DER");
    auto cert = der ? load_der(ctx, *input, limits, &*input) : load(ctx, content, limits);
    if (cert) cert->source_path_ = std::make_shared<const std::filesystem::path>(std::move(*source));
    return cert;
}

result<certificate> certificate_loader::load_file(const std::filesystem::path& path,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_file(*ctx, path, limits);
}

result<certificate> certificate_loader::load_pem(std::string_view cert_pem, std::string_view key_pem,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem(*ctx, cert_pem, key_pem, limits);
}

static result<certificate> load_identity(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, std::optional<byte_view> password, certificate_limits limits)
{
    auto input = std::as_bytes(std::span(cert_pem));
    if (!input.empty() && input.front() == std::byte{0x30}) return invalid("expected certificate PEM");
    auto cert = certificate_loader::load(ctx, input, limits);
    if (!cert) return std::unexpected(cert.error());
    auto key = password ? crypto::private_key::import_from_encrypted_pem(ctx, key_pem, *password)
                        : crypto::private_key::import_from_pem(ctx, key_pem);
    if (!key) return std::unexpected(key.error());
    return cert->copy_with_private_key(*key);
}

result<certificate> certificate_loader::load_pem(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, certificate_limits limits)
{
    return load_identity(ctx, cert_pem, key_pem, std::nullopt, limits);
}

result<certificate> certificate_loader::load_encrypted_pem(std::string_view cert_pem, std::string_view key_pem,
    byte_view password, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_encrypted_pem(*ctx, cert_pem, key_pem, password, limits);
}

result<certificate> certificate_loader::load_encrypted_pem(const provider_context& ctx, std::string_view cert_pem,
    std::string_view key_pem, byte_view password, certificate_limits limits)
{
    return load_identity(ctx, cert_pem, key_pem, password, limits);
}

result<certificate> certificate_loader::load_combined_pem(std::string_view pem, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_combined_pem(*ctx, pem, limits);
}

static result<certificate> load_combined_identity(const provider_context& ctx, std::string_view pem,
    std::optional<byte_view> password, certificate_limits limits)
{
    if (!valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    if (pem.size() > limits.max_input_bytes) return std::unexpected(error{errc::limit_exceeded, "combined PEM"});
    constexpr std::string_view begin = "-----BEGIN ";
    pem = crypto::detail::trim_pem(pem);
    if (!pem.starts_with(begin)) return invalid("combined PEM header");
    auto second = pem.find(begin, begin.size());
    if (second == pem.npos || pem[second - 1] != '\n' || pem.find(begin, second + begin.size()) != pem.npos) {
        return invalid("expected two PEM blocks");
    }
    auto cert = crypto::detail::trim_pem(pem.substr(0, second));
    auto key = pem.substr(second);
    if (key.starts_with(begin_pem)) std::swap(cert, key);
    if (!cert.starts_with(begin_pem) || key.starts_with(begin_pem)) return invalid("expected one certificate");
    return load_identity(ctx, cert, key, password, limits);
}

result<certificate> certificate_loader::load_combined_pem(const provider_context& ctx, std::string_view pem,
    certificate_limits limits)
{
    return load_combined_identity(ctx, pem, std::nullopt, limits);
}

result<certificate> certificate_loader::load_combined_encrypted_pem(std::string_view pem,
    byte_view password, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_combined_encrypted_pem(*ctx, pem, password, limits);
}

result<certificate> certificate_loader::load_combined_encrypted_pem(const provider_context& ctx,
    std::string_view pem, byte_view password, certificate_limits limits)
{
    return load_combined_identity(ctx, pem, password, limits);
}

static std::string_view pem_file_text(const secure_buffer& file)
{
    auto content = detail::pem_file_content(file.bytes());
    if (content.empty()) return {};
    return {reinterpret_cast<const char*>(content.data()), content.size()};
}

result<certificate> certificate_loader::load_identity_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, const std::optional<std::filesystem::path>& key_path,
    std::optional<byte_view> password, certificate_limits limits)
{
    if (!valid_limits(limits)) return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    auto source = absolute_file(cert_path);
    if (!source) return std::unexpected(source.error());
    auto file = detail::read_certificate_file<secure_buffer>(*source, limits.max_input_bytes);
    if (!file) return std::unexpected(file.error());
    auto text = pem_file_text(*file);
    auto read = [&]() -> result<certificate> {
        if (!key_path) return load_combined_identity(ctx, text, password, limits);
        auto path = absolute_file(*key_path);
        if (!path) return std::unexpected(path.error());
        std::error_code ec;
        if (*path == *source || std::filesystem::equivalent(*source, *path, ec)) {
            return load_combined_identity(ctx, text, password, limits);
        }
        if (ec) return std::unexpected(error{errc::io_error, "compare PEM file paths"});
        auto key = detail::read_certificate_file<secure_buffer>(*path, crypto::detail::max_key_pem);
        if (!key) return std::unexpected(key.error());
        return load_identity(ctx, text, pem_file_text(*key), password, limits);
    };
    auto cert = read();
    if (cert) cert->source_path_ = std::make_shared<const std::filesystem::path>(std::move(*source));
    return cert;
}

result<certificate> certificate_loader::load_pem_file(const std::filesystem::path& cert_path,
    const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem_file(*ctx, cert_path, key_path, limits);
}

result<certificate> certificate_loader::load_pem_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    return load_identity_file(ctx, cert_path, key_path, std::nullopt, limits);
}

result<certificate> certificate_loader::load_encrypted_pem_file(const std::filesystem::path& cert_path,
    byte_view password, const std::optional<std::filesystem::path>& key_path, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_encrypted_pem_file(*ctx, cert_path, password, key_path, limits);
}

result<certificate> certificate_loader::load_encrypted_pem_file(const provider_context& ctx,
    const std::filesystem::path& cert_path, byte_view password, const std::optional<std::filesystem::path>& key_path,
    certificate_limits limits)
{
    return load_identity_file(ctx, cert_path, key_path, password, limits);
}

result<certificate_collection> certificate_loader::load_pem_bundle(byte_view input, certificate_collection_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pem_bundle(*ctx, input, limits);
}

// PemEncoding.TryFind accepts one final UTF-16 code unit after a footer.
static bool valid_pem_suffix(std::string_view suffix)
{
    if (suffix.empty() || whitespace.contains(suffix.front())) return true;
    auto first = static_cast<unsigned char>(suffix.front());
    if (suffix.size() == 1) return first < 0x80;
    if (suffix.size() > 3 || (suffix[1] & 0xc0) != 0x80) return false;
    if (suffix.size() == 2) return first >= 0xc2 && first <= 0xdf;
    auto second = static_cast<unsigned char>(suffix[1]);
    return first >= 0xe0 && first <= 0xef && (suffix[2] & 0xc0) == 0x80 &&
        !(first == 0xe0 && second < 0xa0) && !(first == 0xed && second >= 0xa0);
}

result<certificate_collection> certificate_loader::load_pem_bundle(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits)
{
    return load_pem_bundle(ctx, input, limits, limits.max_input_bytes);
}

result<certificate_collection> certificate_loader::load_pem_bundle(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits, std::size_t remaining_der)
{
    auto checked = check_collection_input(input, limits);
    if (!checked) return std::unexpected(checked.error());
    certificate_collection certificates(ctx);
    if (input.empty()) return certificates;
    std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
    std::size_t offset = 0;
    while (true) {
        auto start = text.find(begin_pem, offset);
        if (start == text.npos) break;
        offset = start + begin_pem.size();
        if (start && !whitespace.contains(text[start - 1])) continue;
        // A hyphen cannot occur in Base64. Stop there so a malformed block
        // cannot swallow a later valid one or cause repeated scans of the tail.
        auto end = text.find('-', offset);
        if (end == text.npos) break;
        if (!text.substr(end).starts_with(end_pem)) continue;
        auto after = end + end_pem.size();
        if (!valid_pem_suffix(text.substr(after))) continue;
        auto encoded = text.substr(offset, end - offset);
        offset = after;
        auto size = decoded_size(encoded);
        if (!size) continue; // Not a PEM block recognized by ImportFromPem.
        if (!*size) return invalid("empty certificate");
        if (after - start > limits.per_certificate.max_input_bytes ||
            certificates.size() == limits.max_certificates || *size > remaining_der ||
            *size > limits.per_certificate.max_der_bytes) {
            return std::unexpected(error{errc::limit_exceeded, "PEM certificate collection"});
        }
        remaining_der -= *size;
        auto decoded = decode_certificate_base64(ctx.selected_provider(), encoded, *size);
        if (!decoded) return std::unexpected(decoded.error());
        auto cert = load_der(ctx, *decoded, limits.per_certificate, &*decoded);
        if (!cert) return std::unexpected(cert.error());
        if (auto added = certificates.add(*cert); !added) return std::unexpected(added.error());
    }
    return certificates;
}

result<void> certificate_collection::import_from_pem(std::string_view text, certificate_collection_limits limits)
{
    auto loaded = certificate_loader::load_pem_bundle(context_, std::as_bytes(std::span(text)), limits);
    if (!loaded) return std::unexpected(loaded.error());
    return add_range(*loaded);
}

result<std::string> certificate_collection::export_certificate_pems() const
{
    constexpr certificate_collection_limits limits;
    if (size() > limits.max_certificates) return std::unexpected(error{errc::limit_exceeded, "PEM certificate count"});
    std::string output;
    for (const auto& cert : entries_) {
        auto pem = cert.export_pem();
        if (!pem) return std::unexpected(pem.error());
        auto required = pem->size() + (output.empty() ? 0 : 1);
        if (required > limits.max_input_bytes - output.size()) {
            return std::unexpected(error{errc::limit_exceeded, "PEM collection size"});
        }
        if (!output.empty()) output += '\n';
        output += *pem;
    }
    return output;
}

// Native bundle loaders also accept signed messages. Check the certificates-only
// envelope and pass original certificate slices to the bounded native loader.
static result<byte_view> pkcs7_certificates(byte_view input)
{
    using namespace std::string_view_literals;
    constexpr auto signed_data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"sv;
    constexpr auto data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"sv;
    auto matches = [](const std::optional<der::element>& item, unsigned tag, std::string_view value) {
        return item && item->tag == tag && std::ranges::equal(item->value, std::as_bytes(std::span(value)));
    };

    der::reader outer(input);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return invalid("PKCS7 framing");
    der::reader info(sequence->value);
    if (!matches(info.take(), 0x06, signed_data_oid)) return invalid("PKCS7 content type");
    auto wrapper = info.take();
    if (!wrapper || wrapper->tag != 0xa0 || !info.empty()) return invalid("PKCS7 content");
    der::reader content(wrapper->value);
    auto signed_data = content.take();
    if (!signed_data || signed_data->tag != 0x30 || !content.empty()) return invalid("PKCS7 SignedData");
    der::reader fields(signed_data->value);
    if (!matches(fields.take(), 0x02, "\x01"sv) || !matches(fields.take(), 0x31, {})) {
        return invalid("PKCS7 version or digest algorithms");
    }
    auto inner = fields.take();
    if (!inner || inner->tag != 0x30) return invalid("PKCS7 data");
    der::reader data(inner->value);
    if (!matches(data.take(), 0x06, data_oid)) return invalid("PKCS7 data type");
    // OpenSSL may emit an explicit empty OCTET STRING instead of detached data.
    if (!data.empty() && (!matches(data.take(), 0xa0, "\x04\x00"sv) || !data.empty())) {
        return invalid("PKCS7 encapsulated content");
    }
    byte_view certificates;
    auto next = fields.take();
    if (next && next->tag == 0xa0) {
        certificates = next->value;
        next = fields.take();
    }
    if (!matches(next, 0x31, {}) || !fields.empty()) return invalid("PKCS7 CRLs or signers");
    return certificates;
}

result<certificate_collection> certificate_loader::load_pkcs7(byte_view input, certificate_collection_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_pkcs7(*ctx, input, limits);
}

result<certificate_collection> certificate_loader::load_pkcs7(const provider_context& ctx,
    byte_view input, certificate_collection_limits limits)
{
    auto checked = check_collection_input(input, limits);
    if (!checked) return std::unexpected(checked.error());
    if (input.empty()) return invalid("empty PKCS7");
    bytes decoded;
    if (input.front() != std::byte{0x30}) {
        std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
        auto der = decode_pem(ctx.selected_provider(), text, limits.max_input_bytes,
            "-----BEGIN PKCS7-----", "-----END PKCS7-----");
        if (!der) return std::unexpected(der.error());
        decoded = std::move(*der);
        input = decoded;
    }
    auto body = pkcs7_certificates(input);
    if (!body) return std::unexpected(body.error());
    certificate_collection certificates(ctx);
    der::reader entries(*body);
    while (!entries.empty()) {
        auto entry = entries.take();
        if (!entry || entry->tag != 0x30) return invalid("PKCS7 certificate");
        if (certificates.size() == limits.max_certificates) {
            return std::unexpected(error{errc::limit_exceeded, "PKCS7 certificate collection"});
        }
        auto cert = load(ctx, entry->encoded, limits.per_certificate);
        if (!cert) return std::unexpected(cert.error());
        if (auto added = certificates.add(*cert); !added) return std::unexpected(added.error());
    }
    return certificates;
}

result<bytes> certificate_collection::export_pkcs7() const
{
    constexpr certificate_collection_limits limits;
    if (size() > limits.max_certificates) return std::unexpected(error{errc::limit_exceeded, "PKCS7 certificate count"});
    auto remaining = limits.max_input_bytes;
    for (const auto& cert : entries_) {
        if (cert.raw_data().size() > remaining) return std::unexpected(error{errc::limit_exceeded, "PKCS7 size"});
        remaining -= cert.raw_data().size();
    }
    auto encoded = detail::backend_for(selected_provider()).encode_pkcs7(entries_);
    if (!encoded) return std::unexpected(encoded.error());
    if (encoded->size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "PKCS7 size"});
    }
    // Both providers can emit an unsorted SET OF. Keep their envelope, but
    // write the original certificate encodings in DER lexicographic order.
    auto body = pkcs7_certificates(*encoded);
    if (!body || body->size() != limits.max_input_bytes - remaining) {
        return std::unexpected(error{errc::provider_failure, "PKCS7 certificate set"});
    }
    if (size() > 1) {
        std::vector<byte_view> sorted;
        sorted.reserve(size());
        for (const auto& cert : entries_) sorted.push_back(cert.raw_data());
        std::ranges::sort(sorted, [](byte_view a, byte_view b) { return std::ranges::lexicographical_compare(a, b); });
        auto cursor = encoded->data() + (body->data() - encoded->data());
        for (auto der : sorted) cursor = std::ranges::copy(der, cursor).out;
    }
    return encoded;
}

result<std::string> certificate_collection::export_pkcs7_pem() const
{
    auto encoded = export_pkcs7();
    if (!encoded) return std::unexpected(encoded.error());
    auto pem = crypto::detail::encode_pem(selected_provider(), *encoded, "PKCS7");
    if (pem && pem->size() > certificate_collection_limits{}.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "PKCS7 PEM size"});
    }
    return pem;
}

provider certificate::selected_provider() const noexcept { return impl_->context.selected_provider(); }
unsigned certificate::version() const noexcept { return impl_->version(); }
result<std::string> certificate::signature_algorithm() const { return impl_->signature_algorithm(); }

static result<byte_view> subject_public_key_info(byte_view der_bytes)
{
    // Preserve the exact AlgorithmIdentifier (including absent vs NULL parameters)
    // instead of re-encoding it from a provider's decoded key.
    auto outer = der::reader(der_bytes).take();
    if (!outer || outer->tag != 0x30) return invalid("certificate");
    auto tbs = der::reader(outer->value).take();
    if (!tbs || tbs->tag != 0x30) return invalid("TBSCertificate");
    der::reader fields(tbs->value);
    auto serial = fields.take();
    if (serial && serial->tag == 0xa0) serial = fields.take();
    if (!serial || serial->tag != 0x02) return invalid("serial number");
    // Signature, issuer, validity, subject, then SubjectPublicKeyInfo.
    for (int i = 0; i < 4; ++i) {
        auto field = fields.take();
        if (!field || field->tag != 0x30) return invalid("TBSCertificate");
    }
    auto spki = fields.take();
    if (!spki || spki->tag != 0x30) return invalid("SubjectPublicKeyInfo");
    return spki->encoded;
}

result<crypto::public_key> certificate::public_key() const
{
    struct certificate_key final : crypto::detail::public_key_impl {
        certificate_key(detail::certificate_ptr cert, std::string oid, byte_view spki)
            : public_key_impl(cert->context, std::move(oid), spki), cert(std::move(cert)) {}

        result<unsigned> key_size() const override { return cert->key_size(); }
        detail::certificate_ptr cert;
    };

    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    auto algorithm = impl_->key_algorithm();
    if (!algorithm) return std::unexpected(algorithm.error());
    return certificate_key::wrap(std::make_shared<certificate_key>(impl_, std::move(*algorithm), *spki));
}

bool certificate::has_private_key() const noexcept
{
    return key_ || (impl_ && impl_->has_native_key());
}

static result<void> check_ec_signing_usage(const certificate& cert)
{
    auto usage = cert.get_extension<key_usage>();
    if (!usage) return std::unexpected(usage.error());
    constexpr auto signing = key_usage_flags::digital_signature | key_usage_flags::non_repudiation |
        key_usage_flags::key_cert_sign | key_usage_flags::crl_sign;
    if (*usage && (*usage)->value.has(key_usage_flags::key_agreement) &&
        ((*usage)->value.flags & signing) == key_usage_flags::none) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, "EC signing usage"});
    }
    return {};
}

result<crypto::private_key> certificate::get_private_key() const
{
    constexpr auto operation = "certificate::get_private_key";
    if (!impl_) return std::unexpected(error{errc::invalid_state, operation});
    if (key_) return crypto::detail::private_key_impl::wrap(key_);
    if (!impl_->has_native_key()) return std::unexpected(error{crypto::key_errc::key_not_found, operation});
    auto oid = impl_->key_algorithm();
    if (!oid) return std::unexpected(oid.error());
    crypto::signature_scheme scheme;
    if (*oid == crypto::detail::rsa_oid) {
        scheme = crypto::signature_scheme::rsa_pss_sha256;
    } else if (*oid == crypto::detail::ec_oid) {
        if (auto usage = check_ec_signing_usage(*this); !usage) return std::unexpected(usage.error());
        scheme = crypto::signature_scheme::ecdsa_p256_sha256;
    } else {
        return std::unexpected(error{crypto::key_errc::incompatible_key, operation});
    }
    auto bits = impl_->key_size();
    if (!bits) return std::unexpected(bits.error());
    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    return impl_->acquire_native_key(scheme, *bits, *spki);
}

result<certificate> certificate::copy_with_private_key(const crypto::private_key& key) const
{
    constexpr auto operation = "certificate::copy_with_private_key";
    if (!impl_) return std::unexpected(error{errc::invalid_state, operation});
    if (has_private_key()) return std::unexpected(error{crypto::key_errc::key_already_present, operation});
    auto retained = crypto::detail::private_key_impl::retain(key);
    if (!retained) return std::unexpected(error{errc::invalid_state, operation});
    if (auto status = check_provider(retained->context.selected_provider()); !status) {
        return std::unexpected(status.error());
    }
    auto oid = impl_->key_algorithm();
    if (!oid) return std::unexpected(oid.error());
    const bool ec = retained->scheme == crypto::signature_scheme::ecdsa_p256_sha256;
    if (*oid != (ec ? crypto::detail::ec_oid : crypto::detail::rsa_oid)) {
        return std::unexpected(error{crypto::key_errc::incompatible_key, operation});
    }
    if (ec) {
        if (auto usage = check_ec_signing_usage(*this); !usage) return std::unexpected(usage.error());
    }
    auto spki = subject_public_key_info(raw_data());
    if (!spki) return std::unexpected(spki.error());
    auto match = retained->matches(*spki);
    if (!match) return std::unexpected(match.error());
    if (!*match) return std::unexpected(error{crypto::key_errc::key_mismatch, operation});
    certificate copy(*this);
    copy.key_ = std::move(retained);
    return copy;
}

result<distinguished_name> certificate::subject_name() const { return impl_->subject(); }
result<distinguished_name> certificate::issuer_name() const { return impl_->issuer(); }
result<std::string> certificate::subject() const { return subject_name().transform(&distinguished_name::format); }
result<std::string> certificate::issuer() const { return issuer_name().transform(&distinguished_name::format); }
result<bytes> certificate::normalized_serial_number() const { return impl_->serial_number(); }

result<bytes> certificate::serial_number_bytes() const
{
    auto serial = normalized_serial_number();
    if (!serial) return std::unexpected(serial.error());
    if (!serial->empty() && (der::octet(serial->front()) & 0x80)) serial->insert(serial->begin(), std::byte{});
    return serial;
}

result<std::string> certificate::serial_number() const
{
    return serial_number_bytes().transform(crypto::to_hex);
}

result<std::string> certificate::get_name_info(name_type type, bool for_issuer) const
{
    if (type != name_type::simple_name && type != name_type::dns_name &&
        type != name_type::email_name && type != name_type::url_name) {
        return std::unexpected(error{errc::invalid_argument, "get_name_info"});
    }
    if (type == name_type::simple_name) {
        for (auto oid : {"2.5.4.3", "2.5.4.11", "2.5.4.10", "1.2.840.113549.1.9.1"}) {
            auto value = impl_->attribute(oid, for_issuer);
            if (!value || !value->empty()) return value;
        }
        auto name = for_issuer ? issuer_name() : subject_name();
        if (!name) return std::unexpected(name.error());
        // RDNs are stored in DER order, the reverse of display order.
        if (!name->rdns().empty()) {
            const auto& first = name->rdns().back().front();
            if (first.text) return *first.text;
        }
    }
    auto alt = decoder().get<subject_alternative_name>(
        find_extension(for_issuer ? "2.5.29.18" : subject_alternative_name::oid));
    if (!alt) return std::unexpected(alt.error());
    if (*alt) {
        auto& names = (**alt).value;
        auto& values = type == name_type::dns_name ? names.dns_names :
            type == name_type::url_name ? names.uris : names.emails;
        if (!values.empty()) return std::move(values.front());
    }
    if (type == name_type::email_name) return impl_->attribute("1.2.840.113549.1.9.1", for_issuer);
    if (type == name_type::dns_name) return impl_->attribute("2.5.4.3", for_issuer);
    return std::string{};
}

result<std::chrono::sys_seconds> certificate::not_before() const { return impl_->not_before(); }
result<std::chrono::sys_seconds> certificate::not_after() const { return impl_->not_after(); }

extension_collection::decoder certificate::decoder() const noexcept
{
    return {impl_->limits, &impl_->api};
}

result<std::optional<extension>> certificate::find_extension(std::string_view oid) const
{
    if (!extension_collection::valid_oid(oid)) return std::unexpected(error{errc::invalid_argument, "extension OID"});
    return impl_->find_extension(std::string(oid));
}

result<extension_collection> certificate::extensions() const
{
    auto entries = impl_->extensions();
    if (!entries) return std::unexpected(entries.error());
    extension_collection collection;
    collection.entries_ = std::move(*entries);
    collection.decoder_ = decoder();
    return collection;
}

result<crypto::digest> certificate::fingerprint(crypto::hash_algorithm algorithm) const
{
    return crypto::hash(impl_->context, algorithm, impl_->encoded());
}

result<bytes> certificate::legacy_sha1_thumbprint() const
{
    return impl_->legacy_sha1_thumbprint();
}

bytes certificate::export_der() const
{
    auto data = impl_->encoded();
    return bytes(data.begin(), data.end());
}

result<std::string> certificate::fingerprint_hex(crypto::hash_algorithm algorithm) const
{
    return fingerprint(algorithm).transform([](const crypto::digest& digest) { return crypto::to_hex(digest.value); });
}

std::optional<std::filesystem::path> certificate::source_path() const
{
    if (!source_path_) return std::nullopt;
    return *source_path_;
}

byte_view certificate::raw_data() const & noexcept { return impl_->encoded(); }

result<std::string> certificate::export_pem() const
{
    return crypto::detail::encode_pem(selected_provider(), impl_->encoded(), "CERTIFICATE");
}

}
