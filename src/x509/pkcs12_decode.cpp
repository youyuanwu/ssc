module ssc.x509.pkcs12;
import std;
import ssc.x509.der;
import ssc.x509.backend;
import ssc.crypto.key_formats;

namespace ssc::x509::pkcs12 {

using namespace std::string_view_literals;
using der::invalid;
using der::reader;
using crypto::detail::equals;

static constexpr auto data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"sv;
static constexpr auto encrypted_data_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06"sv;
static constexpr auto key_bag_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x02"sv;
static constexpr auto cert_bag_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01\x03"sv;
static constexpr auto x509_oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01"sv;
static constexpr auto sha256_oid = "\x60\x86\x48\x01\x65\x03\x04\x02\x01"sv;

static std::optional<byte_view> take(reader& fields, unsigned tag)
{
    auto item = fields.take();
    if (!item || item->tag != tag) return {};
    return item->value;
}

static std::optional<byte_view> single(byte_view input, unsigned tag)
{
    reader fields(input);
    auto value = take(fields, tag);
    if (!fields.empty()) return {};
    return value;
}

static bool matches(reader& fields, unsigned tag, std::string_view expected)
{
    auto value = take(fields, tag);
    return value && equals(*value, expected);
}

static result<void> check_mac(byte_view encoded, std::size_t maximum)
{
    reader fields(encoded);
    auto digest = take(fields, 0x30);
    auto salt = take(fields, 4);
    if (!digest || !salt || salt->empty()) return invalid("PKCS#12 MacData");
    reader info(*digest);
    auto identifier = take(info, 0x30);
    auto mac = take(info, 4);
    if (!identifier || !mac || !info.empty()) return invalid("PKCS#12 DigestInfo");
    reader algorithm(*identifier);
    if (!matches(algorithm, 6, sha256_oid)) return std::unexpected(error{errc::not_supported, "PKCS#12 MAC algorithm"});
    if ((!algorithm.empty() && !matches(algorithm, 5, {})) || !algorithm.empty() || mac->size() != 32) {
        return invalid("PKCS#12 SHA-256 MAC");
    }
    if (salt->size() > 1024) return limit("PKCS#12 MAC salt");
    std::size_t iterations = 1;
    if (!fields.empty()) {
        auto count = take(fields, 2);
        if (!count || count->empty() || count->front() >= std::byte{0x80} || !fields.empty()) {
            return invalid("PKCS#12 MAC iterations");
        }
        if (count->size() > 4) return limit("PKCS#12 MAC iterations");
        iterations = 0;
        for (auto b : *count) iterations = iterations * 256 + der::octet(b);
        if (!iterations) return invalid("PKCS#12 MAC iterations");
    }
    if (iterations > maximum) return limit("PKCS#12 MAC iterations");
    return {};
}

static result<byte_view> envelope(byte_view input, const pkcs12_loader_limits& limits)
{
    auto sequence = single(input, 0x30);
    if (!sequence) return invalid("PKCS#12 framing");
    reader fields(*sequence);
    if (!matches(fields, 2, "\x03"sv)) return invalid("PKCS#12 version");
    auto info = take(fields, 0x30);
    auto mac = take(fields, 0x30);
    if (!info || !mac || !fields.empty()) return invalid("PKCS#12 authenticated content");
    if (auto status = check_mac(*mac, limits.mac_iteration_limit); !status) return std::unexpected(status.error());
    reader content(*info);
    if (!matches(content, 6, data_oid)) return invalid("PKCS#12 authSafe type");
    auto wrapper = take(content, 0xa0);
    if (!wrapper || !content.empty()) return invalid("PKCS#12 authSafe");
    auto octets = single(*wrapper, 4);
    if (!octets) return invalid("PKCS#12 authSafe octets");
    return *octets;
}

struct byte_less {
    bool operator()(byte_view a, byte_view b) const { return std::ranges::lexicographical_compare(a, b); }
};

struct decoder {
    const provider_context& ctx;
    const pkcs12_loader_limits& limits;
    std::string_view password;
    std::size_t remaining_kdf = limits.total_kdf_iteration_limit;
    std::size_t attributes = 0;
    std::vector<certificate> certificates;
    std::optional<std::multiset<byte_view, byte_less>> expected_certs;
    secure_buffer key_storage{};
    std::optional<crypto::detail::encrypted_key_input> key;

    result<void> structure(byte_view encoded) const
    {
        certificate_limits bounds;
        bounds.max_der_bytes = limits.max_input_bytes;
        bounds.max_depth = limits.max_depth;
        return der::check(encoded, bounds);
    }

    result<void> charge(const crypto::detail::encrypted_key_input& params)
    {
        auto count = static_cast<std::size_t>(params.iterations);
        if (count > limits.individual_kdf_iteration_limit || count > remaining_kdf) return limit("PKCS#12 PBKDF2");
        if (params.salt.size() > 1024) return limit("PKCS#12 PBKDF2 salt");
        remaining_kdf -= count;
        return {};
    }

    result<void> check_attributes(byte_view input)
    {
        reader entries(input);
        std::set<byte_view, byte_less> seen;
        while (!entries.empty()) {
            if (++attributes > limits.max_attributes) return limit("PKCS#12 attributes");
            auto item = take(entries, 0x30);
            if (!item) return invalid("PKCS#12 attribute");
            reader fields(*item);
            auto oid = take(fields, 6);
            auto values = take(fields, 0x31);
            if (!oid || oid->empty() || !values || !fields.empty()) return invalid("PKCS#12 attribute fields");
            // Empty named sets (e.g. Microsoft's machine-key marker) carry no storage authority.
            reader items(*values);
            if (!items.empty() && !items.take()) return invalid("PKCS#12 attribute value");
            if (!items.empty() || !seen.insert(*oid).second) return limit("PKCS#12 duplicate attributes");
        }
        return {};
    }

    result<void> bag(byte_view encoded)
    {
        reader fields(encoded);
        auto oid = take(fields, 6);
        auto value = take(fields, 0xa0);
        if (!oid || !value) return invalid("PKCS#12 SafeBag");
        if (!fields.empty()) {
            auto items = take(fields, 0x31);
            if (!items || !fields.empty()) return invalid("PKCS#12 bag attributes");
            if (auto status = check_attributes(*items); !status) return status;
        }
        if (equals(*oid, key_bag_oid)) {
            if (!limits.max_keys || key) return limit("PKCS#12 keys");
            if (value->size() > crypto::detail::max_key_der) return limit("encrypted PKCS#8 DER");
            // Keep the parsed views valid after an enclosing decrypted safe is wiped.
            key_storage.resize(value->size());
            std::ranges::copy(*value, key_storage.bytes().begin());
            auto params = crypto::detail::inspect_encrypted_key(key_storage.bytes());
            if (!params) return std::unexpected(params.error());
            if (auto status = charge(*params); !status) return status;
            key = *params;
            return {};
        }
        if (!equals(*oid, cert_bag_oid)) return std::unexpected(error{errc::not_supported, "PKCS#12 bag type"});
        if (certificates.size() >= limits.max_certificates) return limit("PKCS#12 certificates");
        auto sequence = single(*value, 0x30);
        if (!sequence) return invalid("PKCS#12 CertBag");
        reader cert(*sequence);
        if (!matches(cert, 6, x509_oid)) return std::unexpected(error{errc::not_supported, "PKCS#12 certificate type"});
        auto wrapper = take(cert, 0xa0);
        if (!wrapper || !cert.empty()) return invalid("PKCS#12 certificate");
        auto der = single(*wrapper, 4);
        if (!der || der->empty() || der->front() != std::byte{0x30}) return invalid("PKCS#12 certificate DER");
        if (expected_certs) {
            auto match = expected_certs->find(*der);
            if (match == expected_certs->end()) {
                return std::unexpected(error{errc::provider_failure, "PKCS#12 exported certificate"});
            }
            expected_certs->erase(match);
            return {};
        }
        auto loaded = certificate_loader::load(ctx, *der, limits.per_certificate);
        if (!loaded) return std::unexpected(loaded.error());
        certificates.push_back(std::move(*loaded));
        return {};
    }

    result<void> contents(byte_view encoded)
    {
        if (auto status = structure(encoded); !status) return status;
        auto sequence = single(encoded, 0x30);
        if (!sequence) return invalid("PKCS#12 SafeContents");
        reader entries(*sequence);
        while (!entries.empty()) {
            auto item = take(entries, 0x30);
            if (!item) return invalid("PKCS#12 SafeBag");
            if (auto status = bag(*item); !status) return status;
        }
        return {};
    }

    result<void> safe(byte_view encoded)
    {
        reader info(encoded);
        auto oid = take(info, 6);
        auto wrapper = take(info, 0xa0);
        if (!oid || !wrapper || !info.empty()) return invalid("PKCS#12 ContentInfo");
        if (equals(*oid, data_oid)) {
            auto data = single(*wrapper, 4);
            if (!data) return invalid("PKCS#12 data");
            return contents(*data);
        }
        if (!equals(*oid, encrypted_data_oid)) return std::unexpected(error{errc::not_supported, "PKCS#12 safe type"});
        auto sequence = single(*wrapper, 0x30);
        if (!sequence) return invalid("PKCS#12 EncryptedData");
        reader encrypted(*sequence);
        if (!matches(encrypted, 2, "\x00"sv)) return invalid("PKCS#12 EncryptedData version");
        auto inner = take(encrypted, 0x30);
        if (!inner || !encrypted.empty()) return invalid("PKCS#12 EncryptedContentInfo");
        reader fields(*inner);
        if (!matches(fields, 6, data_oid)) return invalid("PKCS#12 encrypted content type");
        auto algorithm = fields.take();
        auto ciphertext = take(fields, 0x80);
        if (!algorithm || !ciphertext || !fields.empty()) return invalid("PKCS#12 encrypted content");
        auto params = crypto::detail::inspect_pbes2(algorithm->encoded, *ciphertext);
        if (!params) return std::unexpected(params.error());
        if (auto status = charge(*params); !status) return status;
        auto plain = crypto::detail::decrypt_pbes2(ctx, std::as_bytes(std::span(password)), *params);
        if (!plain) return std::unexpected(plain.error());
        return contents(plain->bytes());
    }
};

static result<void> decode(decoder& state, byte_view input)
{
    if (auto status = state.structure(input); !status) return status;
    auto authenticated = envelope(input, state.limits);
    if (!authenticated) return std::unexpected(authenticated.error());
    const auto& backend = detail::backend_for(state.ctx.selected_provider());
    if (auto status = backend.verify_pkcs12_mac(input, state.password); !status) return status;
    if (auto status = state.structure(*authenticated); !status) return status;
    auto sequence = single(*authenticated, 0x30);
    if (!sequence) return invalid("PKCS#12 AuthenticatedSafe");
    reader safes(*sequence);
    std::size_t count = 0;
    while (!safes.empty()) {
        if (++count > state.limits.max_safes) return limit("PKCS#12 safes");
        auto safe = take(safes, 0x30);
        if (!safe) return invalid("PKCS#12 safe");
        if (auto status = state.safe(*safe); !status) return status;
    }
    if (!state.key) return std::unexpected(error{crypto::key_errc::key_not_found, "PKCS#12 key"});
    return {};
}

result<bags> read(const provider_context& ctx, byte_view input, std::string_view password,
    const pkcs12_loader_limits& limits, crypto::key_export_policy policy)
{
    decoder state{ctx, limits, password};
    if (auto status = decode(state, input); !status) return std::unexpected(status.error());
    // Only authenticated, fully admitted bundles may report key format and curve errors.
    auto plain = crypto::detail::decrypt_pbes2(ctx, std::as_bytes(std::span(password)), *state.key);
    if (!plain) return std::unexpected(plain.error());
    auto key = crypto::private_key::import_unencrypted_der(ctx, crypto::private_key_format::pkcs8, plain->bytes(), policy);
    if (!key) return std::unexpected(key.error());
    return bags{std::move(state.certificates), std::move(*key)};
}

result<void> check_export(const provider_context& ctx, byte_view input, std::string_view password,
    std::span<const certificate> certificates)
{
    constexpr pkcs12_loader_limits limits;
    decoder state{ctx, limits, password};
    state.expected_certs.emplace();
    for (const auto& cert : certificates) state.expected_certs->insert(cert.raw_data());
    if (auto status = decode(state, input); !status) return status;
    if (!state.expected_certs->empty()) {
        return std::unexpected(error{errc::provider_failure, "PKCS#12 missing exported certificate"});
    }
    return {};
}

}
