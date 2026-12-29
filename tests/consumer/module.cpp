#include <filesystem>
import ssc.x509;

ssc::result<ssc::x509::certificate> module_load()
{
    return ssc::x509::certificate_loader::load_file("certificate.pem");
}

ssc::result<ssc::crypto::digest> module_digest(ssc::crypto::hasher stream)
{
    return stream.finish();
}
