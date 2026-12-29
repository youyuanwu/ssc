module;
#include <ssc/core.hpp>
#include <memory>

export module ssc.x509.backend;

export namespace ssc {
    using ::ssc::byte_view;
    using ::ssc::errc;
    using ::ssc::error;
    using ::ssc::error_source;
    using ::ssc::result;
}

export {
#include "x509_backend.hpp"
}
