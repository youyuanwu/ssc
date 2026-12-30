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
    using ::ssc::cms::signature_mode;
    using ::ssc::cms::signature_check;
    using ::ssc::cms::sign;
    using ::ssc::cms::check_signature;
    using ::ssc::cms::check_detached_signature;
}
