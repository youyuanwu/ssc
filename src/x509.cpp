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
#include <array>
#include <fstream>
#endif

namespace ssc::x509 {

using der::invalid;
using der::octet;

static constexpr std::string_view begin_pem = "-----BEGIN CERTIFICATE-----";
static constexpr std::string_view end_pem = "-----END CERTIFICATE-----";
static constexpr std::string_view alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static result<bytes> decode_input(byte_view input, const certificate_limits& limits)
{
    if (input.size() > limits.max_input_bytes) {
        return std::unexpected(error{errc::limit_exceeded, "certificate input"});
    }
    if (input.empty()) return invalid("empty certificate");
    if (octet(input.front()) == 0x30) {
        if (input.size() > limits.max_der_bytes) {
            return std::unexpected(error{errc::limit_exceeded, "DER size"});
        }
        return bytes(input.begin(), input.end());
    }

    std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
    auto line = [&] {
        auto pos = text.find('\n');
        auto part = text.substr(0, pos);
        if (pos != text.npos && part.ends_with('\r')) part.remove_suffix(1);
        text.remove_prefix(pos == text.npos ? text.size() : pos + 1);
        return part;
    };
    while (text.starts_with('\n') || text.starts_with("\r\n")) line();
    if (line() != begin_pem) return invalid("PEM header");
    bytes output;
    unsigned bits = 0, pending = 0, padding = 0;
    while (!text.empty()) {
        auto part = line();
        if (part == end_pem) {
            if (output.empty() || pending != padding * 2 || (bits & ((1u << pending) - 1)) ||
                text.find_first_not_of(" \t\r\n") != text.npos) return invalid("PEM ending");
            return output;
        }
        for (char c : part) {
            if (c == '=' && padding < 2) {
                ++padding;
                continue;
            }
            auto digit = alphabet.find(c);
            if (padding || digit == alphabet.npos) return invalid("PEM base64");
            bits = (bits << 6) | static_cast<unsigned>(digit);
            pending += 6;
            if (pending >= 8) {
                if (output.size() >= limits.max_der_bytes) {
                    return std::unexpected(error{errc::limit_exceeded, "DER size"});
                }
                pending -= 8;
                output.push_back(static_cast<std::byte>((bits >> pending) & 255));
            }
        }
    }
    return invalid("PEM footer");
}

static result<std::chrono::sys_seconds> read_time(der::reader& fields)
{
    using namespace std::chrono;
    auto item = fields.take();
    if (!item || (item->tag != 0x17 && item->tag != 0x18)) return invalid("validity");
    auto text = item->value;
    bool utc = item->tag == 0x17;
    if (text.size() != (utc ? 13 : 15) || octet(text.back()) != 'Z') return invalid("validity");
    for (auto b : text.first(text.size() - 1)) {
        if (octet(b) < '0' || octet(b) > '9') return invalid("validity");
    }
    auto pair = [&] {
        auto n = (octet(text[0]) - '0') * 10 + octet(text[1]) - '0';
        text = text.subspan(2);
        return n;
    };
    unsigned y = pair();
    if (utc) y += y >= 50 ? 1900 : 2000;
    else y = y * 100 + pair();
    year_month_day date{year(static_cast<int>(y)), month(pair()), day(pair())};
    auto h = pair(), m = pair(), s = pair();
    if (!date.ok() || h >= 24 || m >= 60 || s >= 60) return invalid("validity");
    return sys_days(date) + hours(h) + minutes(m) + seconds(s);
}

static result<distinguished_name> read_name(der::reader& fields)
{
    auto item = fields.take();
    if (!item) return invalid("certificate name");
    return distinguished_name::from_der(item->encoded);
}

static result<std::vector<extension>> read_extensions(der::reader& fields)
{
    std::vector<extension> entries;
    if (fields.empty()) return entries;
    auto wrapper = fields.take(0xa3);
    if (!wrapper || !fields.empty()) return invalid("extensions");
    auto sequence = der::single(*wrapper, 0x30);
    if (!sequence || sequence->empty()) return invalid("extensions");
    der::reader list(*sequence);
    while (!list.empty()) {
        auto entry = list.take(0x30);
        if (!entry) return invalid("extension");
        der::reader parts(*entry);
        auto oid = der::read_oid(parts);
        if (!oid) return std::unexpected(oid.error());
        bool critical = parts.next_is(0x01);
        if (critical) {
            auto flag = parts.take(0x01);
            if (!flag || flag->size() != 1 || octet(flag->front()) != 255) {
                return invalid("extension critical flag");
            }
        }
        auto value = parts.take(0x04);
        if (!value || !parts.empty()) return invalid("extension value");
        entries.push_back({std::move(*oid), critical, bytes(value->begin(), value->end())});
    }
    return entries;
}

static result<detail::native_certificate> open_native(provider choice, byte_view input)
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return detail::load_crypt32(input);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return detail::load_openssl(input);
#endif
    default: return std::unexpected(error{errc::not_supported, "certificate_loader::load"});
    }
}

struct certificate::state {
    provider_context context;
    detail::native_certificate native;
    bytes encoded;
    bytes serial;
    distinguished_name issuer;
    distinguished_name subject;
    std::chrono::sys_seconds not_before;
    std::chrono::sys_seconds not_after;
    extension_collection extensions;
};

static bool valid_limits(const certificate_limits& limits)
{
    constexpr certificate_limits defaults;
    return limits.max_input_bytes <= defaults.max_input_bytes && limits.max_der_bytes <= defaults.max_der_bytes &&
        limits.max_depth <= defaults.max_depth && limits.max_elements <= defaults.max_elements;
}

result<certificate> certificate_loader::load(const provider_context& ctx, byte_view input,
    certificate_limits limits)
{
    if (!valid_limits(limits)) {
        return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    }
    auto encoded = decode_input(input, limits);
    if (!encoded) return std::unexpected(encoded.error());
    auto checked = der::check(*encoded, limits);
    if (!checked) return std::unexpected(checked.error());
    auto outer = der::single(*encoded, 0x30);
    if (!outer) return invalid("certificate");
    der::reader certificate_fields(*outer);
    auto tbs = certificate_fields.take(0x30);
    if (!tbs || !certificate_fields.take(0x30) || !certificate_fields.take(0x03) ||
        !certificate_fields.empty()) return invalid("certificate fields");
    der::reader fields(*tbs);
    unsigned version = 1;
    if (auto explicit_version = fields.take(0xa0)) {
        auto number = der::single(*explicit_version, 0x02);
        if (!number || number->size() != 1) return invalid("certificate version");
        version = octet(number->front()) + 1;
        if (version != 2 && version != 3) return invalid("certificate version");
    }
    auto integer = fields.take(0x02);
    if (!integer) return invalid("serial number");
    auto serial = der::unsigned_integer(*integer);
    if (!serial) return invalid("serial number");
    if (!fields.take(0x30)) return invalid("signature algorithm");
    auto issuer = read_name(fields);
    if (!issuer) return std::unexpected(issuer.error());
    auto validity = fields.take(0x30);
    if (!validity) return invalid("validity");
    der::reader times(*validity);
    auto start = read_time(times);
    auto end = read_time(times);
    if (!start || !end || !times.empty()) return invalid("validity");
    auto subject = read_name(fields);
    if (!subject) return std::unexpected(subject.error());
    if (!fields.take(0x30)) return invalid("subject public key");
    if (version >= 2) {
        fields.take(0x81);
        fields.take(0x82);
    }
    if (version != 3 && !fields.empty()) return invalid("certificate version");
    auto entries = read_extensions(fields);
    if (!entries) return std::unexpected(entries.error());
    auto native = open_native(ctx.selected_provider(), *encoded);
    if (!native) return std::unexpected(native.error());
    extension_collection extensions;
    extensions.entries_ = std::move(*entries);
    extensions.limits_ = limits;
    bytes number(serial->begin(), serial->end());
    return certificate(std::make_shared<certificate::state>(ctx, std::move(*native),
        std::move(*encoded), std::move(number), std::move(*issuer), std::move(*subject),
        *start, *end, std::move(extensions)));
}

result<certificate> certificate_loader::load(byte_view input, certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load(*ctx, input, limits);
}

result<certificate> certificate_loader::load_file(const provider_context& ctx,
    const std::filesystem::path& path, certificate_limits limits)
{
    if (!valid_limits(limits)) {
        return std::unexpected(error{errc::invalid_argument, "certificate limits"});
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream) return std::unexpected(error{errc::io_error, "open certificate"});
    bytes input;
    std::array<std::byte, 8192> chunk;
    auto maximum = limits.max_input_bytes;
    do {
        auto count = std::min(chunk.size(), maximum - input.size() + 1);
        stream.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(count));
        if (stream.bad() || (stream.fail() && !stream.eof())) {
            return std::unexpected(error{errc::io_error, "read certificate"});
        }
        if (static_cast<std::size_t>(stream.gcount()) > maximum - input.size()) {
            return std::unexpected(error{errc::limit_exceeded, "certificate input"});
        }
        input.insert(input.end(), chunk.begin(), chunk.begin() + stream.gcount());
    } while (!stream.eof());
    return load(ctx, input, limits);
}

result<certificate> certificate_loader::load_file(const std::filesystem::path& path,
    certificate_limits limits)
{
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return load_file(*ctx, path, limits);
}

provider certificate::selected_provider() const noexcept { return data_->context.selected_provider(); }
const distinguished_name& certificate::subject() const noexcept { return data_->subject; }
const distinguished_name& certificate::issuer() const noexcept { return data_->issuer; }
byte_view certificate::serial_number() const noexcept { return data_->serial; }
std::chrono::sys_seconds certificate::not_before() const noexcept { return data_->not_before; }
std::chrono::sys_seconds certificate::not_after() const noexcept { return data_->not_after; }
const extension_collection& certificate::extensions() const noexcept { return data_->extensions; }

result<crypto::digest> certificate::fingerprint(crypto::hash_algorithm algorithm) const
{
    return crypto::hash(data_->context, algorithm, data_->encoded);
}

bytes certificate::export_der() const { return data_->encoded; }

std::string certificate::export_pem() const
{
    std::string output(begin_pem);
    output += '\n';
    unsigned bits = 0, pending = 0, column = 0;
    for (auto b : data_->encoded) {
        bits = (bits << 8) | octet(b);
        pending += 8;
        while (pending >= 6) {
            pending -= 6;
            output += alphabet[(bits >> pending) & 63];
            if (++column == 64) {
                output += '\n';
                column = 0;
            }
        }
    }
    if (pending) {
        output += alphabet[(bits << (6 - pending)) & 63];
        output.append((6 - pending) / 2, '=');
    }
    if (column) output += '\n';
    output += end_pem;
    output += '\n';
    return output;
}

}
