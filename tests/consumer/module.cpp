import ssc.crypto;

ssc::result<ssc::crypto::digest> module_digest(ssc::crypto::hasher stream)
{
    return stream.finish();
}
