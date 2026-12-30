export module ssc.tests.identity;
import std;
import ssc.x509;

// Substitute only the subject key in a public fixture. Its original issuer
// signature is no longer valid; use this only for key association tests.
export ssc::x509::certificate with_subject_spki(const ssc::provider_context& ctx,
    const ssc::x509::certificate& fixture, ssc::byte_view new_spki)
{
    auto der = fixture.export_der();
    auto old_spki = fixture.public_key().value().export_subject_public_key_info();
    auto slot = std::ranges::search(der, old_spki);
    if (slot.size() != new_spki.size()) throw std::logic_error("Unexpected fixture SPKI size");
    std::ranges::copy(new_spki, slot.begin());
    return ssc::x509::certificate_loader::load(ctx, der).value();
}

export ssc::x509::certificate with_subject_key(const ssc::provider_context& ctx,
    const ssc::x509::certificate& fixture, const ssc::crypto::private_key& key)
{
    return with_subject_spki(ctx, fixture, key.public_key().value().export_subject_public_key_info());
}
