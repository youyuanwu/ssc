module;
#include <ssc/core.hpp>

export module ssc.core;

export namespace ssc {
    using ::ssc::errc;
    using ::ssc::make_error_code;
    using ::ssc::error_source;
    using ::ssc::error;
    using ::ssc::result;
    using ::ssc::bytes;
    using ::ssc::byte_view;
    using ::ssc::secure_erase;
    using ::ssc::fixed_time_equals;
    using ::ssc::secure_buffer;
    using ::ssc::secure_string;

    namespace random {
        using ::ssc::random::fill;
    }
}
