#pragma once

namespace ssc::crypto::detail {

extern "C++" result<void> sign_certificate(const private_key& signer, signature_scheme scheme, X509* certificate);

}
