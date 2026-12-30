export module ssc.crypto.hash;
import std;
export import ssc.crypto;

export namespace ssc::crypto::detail {

extern "C++" {
struct hash_state {
    virtual ~hash_state() = default;
    virtual result<void> update(byte_view input) = 0;
    virtual result<bytes> finish(bool reset) = 0;
};
}

using state_ptr = std::unique_ptr<hash_state>;

result<state_ptr> make_openssl_hash(hash_algorithm algorithm);
result<bytes> openssl_digest(hash_algorithm algorithm, byte_view input);
result<bytes> openssl_hmac(hash_algorithm algorithm, byte_view key, byte_view input);
result<state_ptr> make_cng_hash(hash_algorithm algorithm);
result<bytes> cng_digest(hash_algorithm algorithm, byte_view input);
result<bytes> cng_hmac(hash_algorithm algorithm, byte_view key, byte_view input);

}
