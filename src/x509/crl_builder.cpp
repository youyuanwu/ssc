import std;
import ssc.x509;
import ssc.x509.backend;
import ssc.crypto.keys;

namespace ssc::x509 {

using namespace std::chrono;

certificate_revocation_list_builder::certificate_revocation_list_builder(certificate_revocation_list_builder&& other) noexcept
    : entries_(std::move(other.entries_)), serial_bytes_(std::exchange(other.serial_bytes_, 0))
{}

certificate_revocation_list_builder& certificate_revocation_list_builder::operator=(
    certificate_revocation_list_builder&& other) noexcept
{
    if (this != &other) {
        entries_ = std::move(other.entries_);
        serial_bytes_ = std::exchange(other.serial_bytes_, 0);
    }
    return *this;
}

static bool valid_time(sys_seconds time)
{
    return time >= sys_days{year{1950}/January/1} && time < sys_days{year{10000}/January/1};
}

static bool valid_reason(revocation_reason reason)
{
    using enum revocation_reason;
    switch (reason) {
    case unspecified:
    case key_compromise:
    case ca_compromise:
    case affiliation_changed:
    case superseded:
    case cessation_of_operation:
    case certificate_hold:
    case privilege_withdrawn:
    case weak_algorithm_or_key:
        return true;
    default:
        return false;
    }
}

result<void> certificate_revocation_list_builder::add_entry(const certificate& cert,
    std::optional<sys_seconds> revocation_time, std::optional<revocation_reason> reason)
{
    if (!cert.impl_) return std::unexpected(error{errc::invalid_state, "CRL certificate"});
    auto serial = cert.serial_number_bytes();
    if (!serial) return std::unexpected(serial.error());
    return add_entry(*serial, revocation_time, reason);
}

result<void> certificate_revocation_list_builder::add_entry(byte_view serial,
    std::optional<sys_seconds> revocation_time, std::optional<revocation_reason> reason)
{
    if (serial.empty() || (serial.size() > 1 &&
        ((serial[0] == std::byte{} && serial[1] < std::byte{0x80}) ||
         (serial[0] == std::byte{0xff} && serial[1] >= std::byte{0x80})))) {
        return std::unexpected(error{errc::invalid_argument, "CRL serial number"});
    }
    auto time = revocation_time.value_or(floor<seconds>(system_clock::now()));
    if (!valid_time(time)) return std::unexpected(error{errc::invalid_argument, "CRL revocation time"});
    if (reason && !valid_reason(*reason)) return std::unexpected(error{errc::invalid_argument, "CRL reason"});
    if (entries_.size() >= crl_limits{}.max_entries || serial.size() > crl_limits{}.max_der_bytes - serial_bytes_) {
        return std::unexpected(error{errc::limit_exceeded, "CRL entries"});
    }
    entries_.push_back({bytes(serial.begin(), serial.end()), time, reason});
    serial_bytes_ += serial.size();
    return {};
}

bool certificate_revocation_list_builder::remove_entry(byte_view serial)
{
    for (auto it = entries_.rbegin(); it != entries_.rend(); ++it) {
        if (std::ranges::equal(it->serial_number, serial)) {
            serial_bytes_ -= it->serial_number.size();
            entries_.erase(std::next(it).base());
            return true;
        }
    }
    return false;
}

result<certificate_revocation_list> certificate_revocation_list_builder::build(const certificate& issuer,
    std::uint64_t number, sys_seconds next_update, crypto::signature_scheme scheme,
    std::optional<sys_seconds> this_update) const
{
    if constexpr (std::endian::native == std::endian::little) number = std::byteswap(number);
    auto magnitude = std::as_bytes(std::span(&number, 1));
    while (magnitude.size() > 1 && magnitude.front() == std::byte{}) magnitude = magnitude.subspan(1);
    return build(issuer, magnitude, next_update, scheme, this_update);
}

result<certificate_revocation_list> certificate_revocation_list_builder::build(const certificate& issuer,
    byte_view number, sys_seconds next_update, crypto::signature_scheme scheme,
    std::optional<sys_seconds> this_update) const
{
    auto published = this_update.value_or(floor<seconds>(system_clock::now()));
    if (!valid_time(published) || !valid_time(next_update) || next_update <= published) {
        return std::unexpected(error{errc::invalid_argument, "CRL update times"});
    }
    if (number.empty() || (number.size() > 1 && number.front() == std::byte{})) {
        return std::unexpected(error{errc::invalid_argument, "CRL number"});
    }
    if (number.size() > crl_limits{}.max_der_bytes - serial_bytes_) {
        return std::unexpected(error{errc::limit_exceeded, "CRL size"});
    }
    if (!issuer.impl_) return std::unexpected(error{errc::invalid_state, "CRL issuer"});
    if (!issuer.has_private_key()) return std::unexpected(error{crypto::key_errc::key_not_found, "CRL issuer"});
    auto constraints = issuer.get_extension<basic_constraints>();
    if (!constraints) return std::unexpected(constraints.error());
    if (!*constraints || !(*constraints)->value.certificate_authority) {
        return std::unexpected(error{errc::invalid_argument, "CRL issuer basic constraints"});
    }
    auto usage = issuer.get_extension<key_usage>();
    if (!usage) return std::unexpected(usage.error());
    if (*usage && !(*usage)->value.has(key_usage_flags::crl_sign)) {
        return std::unexpected(error{errc::invalid_argument, "CRL issuer key usage"});
    }
    auto ski = issuer.get_extension<subject_key_identifier>();
    if (!ski) return std::unexpected(ski.error());
    auto signer = issuer.get_private_key();
    if (!signer) return std::unexpected(signer.error());
    auto key = crypto::detail::private_key_impl::retain(*signer);
    if (auto status = key->check_scheme(scheme, "CRL signing"); !status) return std::unexpected(status.error());
    byte_view id;
    if (*ski) id = (*ski)->value.key_identifier;
    const auto& native = detail::backend::native(issuer);
    auto der = native.api.sign_crl({issuer, *signer, scheme, id, number, published, next_update, entries_});
    if (!der) return std::unexpected(der.error());
    return certificate_revocation_list::load(native.context, *der);
}

}
