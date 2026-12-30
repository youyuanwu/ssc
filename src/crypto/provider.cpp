import std;
import ssc.crypto;

namespace ssc {

bool provider_context::available(provider choice) noexcept
{
    switch (choice) {
#ifdef SSC_ENABLE_CNG
    case provider::cng: return true;
#endif
#ifdef SSC_ENABLE_OPENSSL
    case provider::openssl: return true;
#endif
    default: return false;
    }
}

result<provider_context> provider_context::create() noexcept
{
#ifdef SSC_ENABLE_CNG
    return create(provider::cng);
#else
    return create(provider::openssl);
#endif
}

result<provider_context> provider_context::create(provider choice) noexcept
{
    if (!available(choice)) {
        return std::unexpected(error{errc::not_supported, "provider_context::create"});
    }
    return provider_context(choice);
}

}
