module;
#include <ssc/cms.hpp>

export module ssc.cms;
export import ssc.x509;

export namespace ssc::cms {
    using ::ssc::cms::errc;
    using ::ssc::cms::make_error_code;
    using ::ssc::cms::encryption_profile;
    using ::ssc::cms::recipient_identifier;
    using ::ssc::cms::encrypt;
    using ::ssc::cms::decrypt;
}
