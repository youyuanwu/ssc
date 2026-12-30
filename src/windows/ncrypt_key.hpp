#pragma once

namespace ssc::crypto::detail {

extern "C++" result<private_key> acquire_ncrypt_key(provider_context ctx, PCCERT_CONTEXT cert,
    signature_scheme scheme, unsigned bits, byte_view spki);

}
