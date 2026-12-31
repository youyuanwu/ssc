#include <ssc/tls.hpp>
#include <utility>

ssc::result<ssc::crypto::digest> module_digest(ssc::crypto::hasher stream);
ssc::result<ssc::x509::certificate_collection> module_load();
ssc::error module_store_error();

bool mixed_round_trip()
{
    const auto failure = module_store_error();
    if (failure.code != ssc::x509::store_errc::already_exists || failure.code.message().empty()) return false;
    auto stream = ssc::crypto::hasher::create(ssc::crypto::hash_algorithm::sha256);
    if (!stream) return false;
    auto result = module_digest(std::move(*stream));
    auto expected = ssc::crypto::hash(ssc::crypto::hash_algorithm::sha256, {});
    auto collection = module_load();
    if (!collection) return false;
    auto matches = collection->find(ssc::x509::by_dns_san{"EXAMPLE.TEST"});
    if (!matches || matches->size() != 1) return false;
    auto context = ssc::tls::certificate_context::create(matches->at(0));
    if (context || context.error().code != ssc::crypto::key_errc::key_not_found) return false;
    auto hostname = matches->at(0).matches_hostname("EXAMPLE.test.", false, false);
    if (!hostname || !*hostname) return false;
    auto invalid_crl = ssc::x509::certificate_revocation_list::load(matches->at(0).raw_data());
    if (invalid_crl || invalid_crl.error().code != ssc::x509::certificate_errc::invalid_encoding) return false;
    ssc::x509::certificate_revocation_list_builder builder;
    auto serial = matches->at(0).serial_number_bytes();
    if (!serial || !builder.add_entry(matches->at(0)) || !builder.remove_entry(*serial)) return false;
    ssc::x509::chain_policy policy;
    policy.trust_mode = ssc::x509::chain_trust_mode::custom_root_trust;
    policy.revocation_mode = ssc::x509::revocation_mode::offline;
    policy.revocation_flag = ssc::x509::revocation_flag::end_certificate_only;
    auto path = ssc::x509::chain::build(matches->at(0), policy);
    if (!path || path->trusted || path->status == ssc::x509::chain_status_flags::none) return false;
    if (path->elements.at(0).revocation.status != ssc::x509::revocation_status::unknown) return false;
    auto memory = ssc::x509::certificate_store::open_memory();
    if (!memory) return false;
    auto install = memory->import_identity(matches->at(0), "unused");
    if (install || install.error().code != ssc::errc::not_supported) return false;
    auto extensions = matches->at(0).extensions();
    if (!extensions) return false;
    auto san = extensions->get<ssc::x509::subject_alternative_name>();
    if (!extensions->get<ssc::x509::authority_information_access>() ||
        !extensions->get<ssc::x509::crl_distribution_points>()) return false;
    return result && expected && *result == *expected && san && *san &&
        (*san)->value.dns_names.size() == 1 && (*san)->value.dns_names.front() == "example.test";
}
