module ssc.crypto.key_formats;
import std;
import ssc.crypto;
#ifdef SSC_ENABLE_CNG
import ssc.crypto.windows;
#endif
#ifdef SSC_ENABLE_OPENSSL
import ssc.crypto.openssl;
#endif
import ssc.encoding.der;

namespace ssc::crypto::detail {

static result<byte_view> algorithm_parameters(asn1::reader& fields, std::string_view expected, unsigned tag)
{
    auto algorithm = fields.take();
    if (!algorithm || algorithm->tag != 0x30) return invalid_key("PKCS#8 AlgorithmIdentifier");
    asn1::reader id(algorithm->value);
    auto oid = id.take();
    if (!oid || oid->tag != 6 || oid->value.empty()) return invalid_key("PKCS#8 algorithm OID");
    if (!equals(oid->value, expected)) return std::unexpected(error{ssc::errc::not_supported, "PKCS#8 encryption profile"});
    if (tag == 5 && id.empty()) return byte_view{};
    auto parameters = id.take();
    if (!parameters || parameters->tag != tag || !id.empty()) return invalid_key("PKCS#8 algorithm parameters");
    return parameters->value;
}

result<encrypted_key_input> inspect_encrypted_key(byte_view input)
{
    if (input.size() > max_key_der) return std::unexpected(error{ssc::errc::limit_exceeded, "encrypted PKCS#8 DER"});
    asn1::reader outer(input);
    auto sequence = outer.take();
    if (!sequence || sequence->tag != 0x30 || !outer.empty()) return invalid_key("encrypted PKCS#8 DER");
    asn1::reader fields(sequence->value);
    auto algorithm = fields.take();
    auto ciphertext = fields.take();
    if (!algorithm || !ciphertext || ciphertext->tag != 4 || !fields.empty()) return invalid_key("PKCS#8 ciphertext");
    return inspect_pbes2(algorithm->encoded, ciphertext->value);
}

result<encrypted_key_input> inspect_pbes2(byte_view algorithm, byte_view ciphertext)
{
    asn1::reader fields(algorithm);
    auto params = algorithm_parameters(fields, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d", 0x30);
    if (!params) return std::unexpected(params.error());
    if (ciphertext.empty() || ciphertext.size() % 16 || !fields.empty()) return invalid_key("PBES2 ciphertext");
    asn1::reader pbes2(*params);
    auto kdf = algorithm_parameters(pbes2, "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c", 0x30);
    if (!kdf) return std::unexpected(kdf.error());
    auto iv = algorithm_parameters(pbes2, "\x60\x86\x48\x01\x65\x03\x04\x01\x2a", 4);
    if (!iv) return std::unexpected(iv.error());
    if (iv->size() != 16 || !pbes2.empty()) return invalid_key("AES-256-CBC parameters");

    asn1::reader pbkdf2(*kdf);
    auto salt = pbkdf2.take();
    if (!salt || salt->tag != 4 || salt->value.size() < 8) return invalid_key("PBKDF2 salt");
    auto count = pbkdf2.take();
    if (!count || count->tag != 2 || count->value.empty() || count->value.front() >= std::byte{0x80} ||
        (count->value.front() == std::byte{} && (count->value.size() == 1 || count->value[1] < std::byte{0x80}))) {
        return invalid_key("PBKDF2 iterations");
    }
    int iterations = 0;
    for (auto b : count->value) {
        iterations = iterations * 256 + static_cast<int>(asn1::octet(b));
        if (iterations > max_iterations) return std::unexpected(error{ssc::errc::limit_exceeded, "PBKDF2 iterations"});
    }
    auto optional = pbkdf2;
    if (auto length = optional.take(); length && length->tag == 2) {
        if (!equals(length->value, "\x20")) return invalid_key("PBKDF2 key length");
        pbkdf2 = optional;
    }
    // The omitted PRF defaults to HMAC-SHA1, outside the supported profile.
    if (pbkdf2.empty()) return std::unexpected(error{ssc::errc::not_supported, "PBKDF2 default PRF"});
    auto prf = algorithm_parameters(pbkdf2, "\x2a\x86\x48\x86\xf7\x0d\x02\x09", 5);
    if (!prf) return std::unexpected(prf.error());
    if (!prf->empty() || !pbkdf2.empty()) return invalid_key("PBKDF2 parameters");
    return encrypted_key_input{salt->value, iterations, *iv, ciphertext};
}

result<secure_buffer> decrypt_pbes2(const provider_context& ctx, byte_view password, const encrypted_key_input& input)
{
    switch (ctx.selected_provider()) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return decrypt_cng_key(password, input);
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return decrypt_openssl_key(password, input);
#endif
    default: return std::unexpected(error{ssc::errc::not_supported, "decrypt PBES2"});
    }
}

}
