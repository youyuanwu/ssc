#include <expected>
#include <filesystem>
import ssc.x509;

ssc::result<ssc::x509::certificate_collection> module_load()
{
    auto cert = ssc::x509::certificate_loader::load_file("certificate.pem");
    if (!cert) return std::unexpected(cert.error());
    auto store = ssc::x509::certificate_store::open_memory();
    if (!store) return std::unexpected(store.error());
    if (auto added = store->add(*cert); !added) return std::unexpected(added.error());
    return store->certificates();
}

ssc::result<ssc::crypto::digest> module_digest(ssc::crypto::hasher stream)
{
    return stream.finish();
}
