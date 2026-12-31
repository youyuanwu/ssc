import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.x509.der;
import ssc.x509.file;
import ssc.x509.input;
import ssc.encoding.pem;

namespace ssc::x509 {

static bool valid_crl_limits(crl_limits limits)
{
    constexpr crl_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_der_bytes <= defaults.max_der_bytes &&
        limits.max_entries <= defaults.max_entries;
}

static bool check_time(const der::element& field, detail::crl_fields& result)
{
    if (field.tag == 0x17) return true;
    if (field.tag != 0x18 || field.value.size() != 15) return false;
    // Crypt32 reports the same decoding error for an invalid date and a
    // valid date before FILETIME's epoch. Only the latter is unsupported.
    std::string_view text(reinterpret_cast<const char*>(field.value.data()), field.value.size());
    if (text.substr(0, 4) >= "1601") return true;
    auto digits = text.substr(0, 14);
    if (digits.find_first_not_of("0123456789") != digits.npos) return false;
    auto pair = [&](std::size_t i) { return (digits[i] - '0') * 10u + (digits[i + 1] - '0'); };
    using namespace std::chrono;
    auto date = year{static_cast<int>(pair(0) * 100 + pair(2))}/month{pair(4)}/day{pair(6)};
    if (!date.ok() || date.year() == year{0} || pair(8) > 23 || pair(10) > 59 || pair(12) > 59) return false;
    result.predates_filetime = true;
    return true;
}

// OpenSSL can reject a CRL while caching its extensions, before the provider
// can report which extension was duplicated or requires unsupported scope.
static result<void> check_extension_ids(byte_view encoded)
{
    der::reader extensions(encoded);
    std::set<std::string_view> seen;
    while (!extensions.empty()) {
        auto ext = extensions.take();
        if (!ext || ext->tag != 0x30) return der::invalid("CRL extension");
        auto oid = der::reader(ext->value).take();
        if (!oid || oid->tag != 0x06 || oid->value.empty()) return der::invalid("CRL extension OID");
        // Comparing the encoded IDs requires minimal, complete base-128 arcs.
        bool start = true;
        for (auto octet : oid->value) {
            if (start && octet == std::byte{0x80}) return der::invalid("CRL extension OID");
            start = der::octet(octet) < 128;
        }
        if (!start) return der::invalid("CRL extension OID");
        std::string_view id(reinterpret_cast<const char*>(oid->value.data()), oid->value.size());
        if (!seen.insert(id).second) {
            return std::unexpected(error{certificate_errc::duplicate_extension, "CRL extension"});
        }
        // deltaCRLIndicator, issuingDistributionPoint, certificateIssuer.
        if (id == "\x55\x1d\x1b" || id == "\x55\x1d\x1c" || id == "\x55\x1d\x1d") {
            return std::unexpected(error{errc::not_supported, "delta, scoped or indirect CRL"});
        }
    }
    return {};
}

// Native decoders normalize INTEGERs differently. Preserve the original signed
// big-endian serial bytes used by .NET and enforce the entry cap before import.
static result<detail::crl_fields> check_crl(byte_view input, crl_limits limits)
{
    auto checked = der::check(input, {.max_der_bytes = limits.max_der_bytes, .max_elements = 1'000'000});
    if (!checked) return std::unexpected(checked.error());
    auto sequence = der::reader(input).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("CertificateList");
    der::reader outer(sequence->value);
    auto tbs = outer.take();
    auto algorithm = outer.take();
    auto signature = outer.take();
    if (!tbs || tbs->tag != 0x30 || !algorithm || algorithm->tag != 0x30 || !signature ||
        signature->tag != 0x03 || signature->value.size() < 2 || signature->value.front() != std::byte{} ||
        !outer.empty()) return der::invalid("CRL signature");

    detail::crl_fields result;
    result.signature_size = signature->value.size() - 1;
    der::reader fields(tbs->value);
    auto inner = fields.take();
    const bool v2 = inner && inner->tag == 0x02;
    if (v2) {
        if (inner->value.size() != 1 || inner->value.front() != std::byte{1}) return der::invalid("CRL version");
        inner = fields.take();
    }
    if (!inner || !std::ranges::equal(inner->encoded, algorithm->encoded)) return der::invalid("CRL algorithms");
    auto issuer = fields.take();
    auto updated = fields.take();
    if (!issuer || issuer->tag != 0x30 || !updated || !check_time(*updated, result)) return der::invalid("CRL issuer or time");
    auto field = fields.take();
    if (field && (field->tag == 0x17 || field->tag == 0x18)) {
        if (!check_time(*field, result)) return der::invalid("CRL next update");
        result.has_next_update = true;
        field = fields.take();
    }
    if (field && field->tag == 0x30) {
        der::reader revoked(field->value);
        while (!revoked.empty()) {
            if (result.entries.size() == limits.max_entries) return std::unexpected(error{errc::limit_exceeded, "CRL entries"});
            auto item = revoked.take();
            if (!item || item->tag != 0x30) return der::invalid("CRL entry");
            der::reader parts(item->value);
            auto serial = parts.take();
            auto time = parts.take();
            if (!serial || serial->tag != 0x02 || !time || !check_time(*time, result)) return der::invalid("CRL serial or time");
            auto number = serial->value;
            if (number.size() > 1 && number[0] == std::byte{0xff} && der::octet(number[1]) >= 128) {
                return der::invalid("CRL serial");
            }
            auto extensions = parts.take();
            if ((extensions && (!v2 || extensions->tag != 0x30)) || !parts.empty()) return der::invalid("CRL entry extensions");
            if (extensions) {
                auto status = check_extension_ids(extensions->value);
                if (!status) return std::unexpected(status.error());
            }
            result.entries.emplace_back().serial_number.assign(number.begin(), number.end());
        }
        field = fields.take();
    }
    if ((field && (!v2 || field->tag != 0xa0)) || !fields.empty()) return der::invalid("CRL extensions");
    if (field) {
        der::reader wrapper(field->value);
        auto extensions = wrapper.take();
        if (!extensions || extensions->tag != 0x30 || !wrapper.empty()) return der::invalid("CRL extensions");
        auto status = check_extension_ids(extensions->value);
        if (!status) return std::unexpected(status.error());
    }
    return result;
}

result<void> detail::crl_impl::read_extensions(std::span<const extension> extensions, revoked_certificate* entry)
{
    for (const auto& ext : extensions) {
        der::reader input(ext.value);
        if (!entry && ext.oid == authority_key_identifier::oid) {
            extension_collection::decoder decoder{{}, &backend_for(context.selected_provider())};
            auto id = decoder.get<authority_key_identifier>(std::optional{ext});
            if (!id) return std::unexpected(id.error());
            authority = std::move((**id).value);
        } else if (!entry && ext.oid == "2.5.29.20") {
            auto integer = input.take();
            if (!integer || integer->tag != 0x02 || !input.empty() || integer->value.empty() ||
                der::octet(integer->value.front()) >= 128) {
                return std::unexpected(error{certificate_errc::invalid_extension, "CRL number"});
            }
            auto value = integer->value;
            if (value.size() > 1 && value.front() == std::byte{}) {
                if (der::octet(value[1]) < 128) return std::unexpected(error{certificate_errc::invalid_extension, "CRL number"});
                value = value.subspan(1);
            }
            number.emplace(value.begin(), value.end());
        } else if (entry && ext.oid == "2.5.29.21") {
            auto reason = input.take();
            if (!reason || reason->tag != 0x0a || !input.empty() || reason->value.size() != 1) {
                return std::unexpected(error{certificate_errc::invalid_extension, "CRL reason"});
            }
            auto code = der::octet(reason->value.front());
            if (code == 7 || code > 11) return std::unexpected(error{certificate_errc::invalid_extension, "CRL reason"});
            if (code == 8) return std::unexpected(error{errc::not_supported, "delta CRL entry"});
            entry->reason = static_cast<revocation_reason>(code);
        } else if (ext.critical) {
            return std::unexpected(error{errc::not_supported, "critical CRL extension"});
        }
    }
    return {};
}

result<certificate_revocation_list> certificate_revocation_list::load(const provider_context& ctx,
    byte_view input, crl_limits limits)
{
    if (!valid_crl_limits(limits)) return std::unexpected(error{errc::invalid_argument, "CRL limits"});
    if (input.size() > limits.max_input_bytes) return std::unexpected(error{errc::limit_exceeded, "CRL input"});
    if (input.empty()) return der::invalid("empty CRL");
    bytes decoded;
    if (input.front() != std::byte{0x30}) {
        auto pem = detail::decode_pem(ctx.selected_provider(),
            {reinterpret_cast<const char*>(input.data()), input.size()}, limits.max_der_bytes,
            "-----BEGIN X509 CRL-----", "-----END X509 CRL-----");
        if (!pem) return std::unexpected(pem.error());
        decoded = std::move(*pem);
        input = decoded;
    }
    auto fields = check_crl(input, limits);
    if (!fields) return std::unexpected(fields.error());
    auto crl = detail::backend_for(ctx.selected_provider()).load_crl(ctx, input, std::move(*fields));
    if (!crl) return std::unexpected(crl.error());
    return certificate_revocation_list(std::move(*crl));
}

result<certificate_revocation_list> certificate_revocation_list::load(byte_view input, crl_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load(*ctx, input, limits);
}

result<certificate_revocation_list> certificate_revocation_list::load_file(const provider_context& ctx,
    const std::filesystem::path& path, crl_limits limits)
{
    if (!valid_crl_limits(limits)) return std::unexpected(error{errc::invalid_argument, "CRL limits"});
    auto source = detail::absolute_file(path);
    if (!source) return std::unexpected(source.error());
    auto input = detail::read_certificate_file<bytes>(*source, limits.max_input_bytes);
    if (!input) return std::unexpected(input.error());
    auto content = detail::pem_file_content(*input);
    if (!content.empty() && content.front() == std::byte{0x30} && content.size() != input->size()) {
        return der::invalid("BOM before CRL DER");
    }
    return load(ctx, content, limits);
}

result<certificate_revocation_list> certificate_revocation_list::load_file(const std::filesystem::path& path,
    crl_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_file(*ctx, path, limits);
}

provider certificate_revocation_list::selected_provider() const noexcept { return impl_->context.selected_provider(); }
std::string certificate_revocation_list::issuer() const { return impl_->issuer.format(); }
const distinguished_name& certificate_revocation_list::issuer_name() const & noexcept { return impl_->issuer; }
std::optional<x509::authority_key_identifier> certificate_revocation_list::authority_key_identifier() const
{
    return impl_->authority;
}
std::optional<bytes> certificate_revocation_list::number() const { return impl_->number; }
std::chrono::sys_seconds certificate_revocation_list::this_update() const noexcept { return impl_->this_update; }
std::optional<std::chrono::sys_seconds> certificate_revocation_list::next_update() const noexcept { return impl_->next_update; }
std::span<const revoked_certificate> certificate_revocation_list::entries() const & noexcept { return impl_->entries; }

std::optional<revoked_certificate> certificate_revocation_list::find(byte_view serial_number) const
{
    for (const auto& entry : impl_->entries | std::views::reverse) {
        if (std::ranges::equal(entry.serial_number, serial_number)) return entry;
    }
    return std::nullopt;
}

result<bool> certificate_revocation_list::verify_signature(const certificate& issuer) const
{
    if (!impl_) return std::unexpected(error{errc::invalid_state, "CRL signature"});
    if (auto status = issuer.check_provider(selected_provider()); !status) return std::unexpected(status.error());
    return impl_->verify_signature(issuer);
}

bytes certificate_revocation_list::export_der() const { return impl_->encoded; }
result<std::string> certificate_revocation_list::export_pem() const
{
    return encoding::encode_pem(selected_provider(), impl_->encoded, "X509 CRL");
}

}
