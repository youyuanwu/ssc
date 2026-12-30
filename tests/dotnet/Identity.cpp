module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

crypto::private_key generate_key(const provider_context& ctx, crypto::signature_scheme scheme)
{
    constexpr auto allow = crypto::key_export_policy::exportable;
    return scheme != crypto::signature_scheme::ecdsa_p256_sha256
        ? crypto::private_key::generate_rsa(ctx, 2048, allow).value()
        : crypto::private_key::generate_ec(ctx, crypto::ec_curve::nist_p256, allow).value();
}

certificate issue_leaf(const provider_context& ctx, crypto::signature_scheme scheme)
{
    auto signer = generate_key(ctx, scheme);
    send("spki", signer.public_key().value().export_subject_public_key_info());
    auto issued = read_text("leaf");
    auto leaf = certificate_loader::load(ctx, std::as_bytes(std::span(issued))).value();
    auto attached = leaf.copy_with_private_key(signer).value();
    if (leaf.has_private_key() || !attached.has_private_key() || !std::ranges::equal(leaf.raw_data(), attached.raw_data())) {
        throw std::runtime_error("Incorrect key association");
    }
    return attached;
}

certificate self_signed(const crypto::private_key& signer, crypto::signature_scheme scheme)
{
    auto request = certificate_request::create("CN=host.example.test, O=SSC, C=US",
        signer, scheme).value();
    request.add_extension(basic_constraints{}, true).value();
    request.add_extension(key_usage{key_usage_flags::digital_signature}, true).value();
    request.add_extension(enhanced_key_usage{{"1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"}}, false).value();
    subject_alternative_name names;
    names.dns_names.emplace_back("host.example.test");
    names.ip_addresses.push_back({std::byte{127}, std::byte{}, std::byte{}, std::byte{1}});
    request.add_extension(names, false).value();
    using namespace std::chrono;
    return request.create_self_signed(sys_days{year{2025}/January/1}, sys_days{year{2026}/January/1}).value();
}
