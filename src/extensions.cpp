#ifdef SSC_BUILD_MODULES
import std;
import ssc.x509;
import ssc.x509.der;
import ssc.x509.backend;
#else
#include "der.hpp"
#include "x509_backend.hpp"
#include <bit>
#endif

namespace ssc::x509 {

result<distinguished_name> distinguished_name::from_der(byte_view input)
{
    auto status = der::check(input, {});
    if (!status) return std::unexpected(status.error());
    auto ctx = provider_context::create();
    if (!ctx) return std::unexpected(ctx.error());
    return detail::backend_for(ctx->selected_provider()).name(input);
}

result<distinguished_name> detail::certificate_impl::make_name(byte_view encoded,
    std::vector<relative_distinguished_name> rdns)
{
    // Native decoders supply the groups and OIDs. Slice the original attribute
    // values so string tags and bytes survive native Unicode conversions.
    auto sequence = der::reader(encoded).take();
    if (!sequence || sequence->tag != 0x30) return der::invalid("X.500 name");
    der::reader sets(sequence->value);
    for (auto& rdn : rdns) {
        auto set = sets.take();
        if (!set || set->tag != 0x31 || rdn.empty()) return der::invalid("X.500 RDN");
        der::reader entries(set->value);
        for (auto& attr : rdn) {
            auto entry = entries.take();
            if (!entry || entry->tag != 0x30) return der::invalid("X.500 attribute");
            der::reader fields(entry->value);
            auto oid = fields.take();
            auto value = fields.take();
            if (!oid || oid->tag != 0x06 || !value || !fields.empty()) return der::invalid("X.500 value");
            attr.encoded_value.assign(value->encoded.begin(), value->encoded.end());
            if (value->tag == 0x0c || value->tag == 0x13 || value->tag == 0x16) {
                attr.text.emplace(reinterpret_cast<const char*>(value->value.data()), value->value.size());
            }
        }
        if (!entries.empty()) return der::invalid("X.500 RDN");
    }
    if (!sets.empty()) return der::invalid("X.500 name");
    distinguished_name name;
    name.encoded_.assign(encoded.begin(), encoded.end());
    name.rdns_ = std::move(rdns);
    return name;
}

result<void> extension_collection::check_value(byte_view input) const
{
    return der::check(input, limits_);
}

result<void> extension_collection::decode(byte_view input, basic_constraints& value) const
{
    auto status = backend_->constraints(input, value);
    if (!status) return status;
    // DER omits the default FALSE flag, and only a CA can specify a path length.
    if (!value.ca && (value.path_length || input.size() != 2)) return der::invalid("basic constraints");
    return {};
}

result<void> extension_collection::decode(byte_view input, key_usage& value) const
{
    // Native decoders can silently mask bad padding or ignore unknown usage bits.
    auto last = der::octet(input.back());
    if ((input.size() != 4 && input.size() != 5) || !last ||
        der::octet(input[2]) != static_cast<unsigned>(std::countr_zero(last)) ||
        (input.size() == 5 && last != 128)) return der::invalid("key usage bits");
    return backend_->usage(input, value);
}

result<void> extension_collection::decode(byte_view input, enhanced_key_usage& value) const
{
    auto status = backend_->purposes(input, value);
    if (!status) return status;
    if (value.purposes.empty()) return der::invalid("enhanced key usage");
    return {};
}

result<void> extension_collection::decode(byte_view input, subject_alternative_name& value) const
{
    return backend_->alt_names(input, value);
}

}
