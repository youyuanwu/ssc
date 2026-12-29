module;
#include "hash_state.hpp"

export module ssc.crypto.backend;

// Implementation units need these global types, not the full public headers.
export namespace ssc {
    using ::ssc::byte_view;
    using ::ssc::bytes;
    using ::ssc::errc;
    using ::ssc::error;
    using ::ssc::error_source;
    using ::ssc::result;

    namespace crypto {
        using ::ssc::crypto::hash_algorithm;
        namespace detail {
            using ::ssc::crypto::detail::hash_state;
            using ::ssc::crypto::detail::state_ptr;
        }
    }
}

export {
#include "backend.hpp"
}
