module ssc.tests.dotnet;
import std;
import ssc.cms;

using namespace ssc;
using namespace ssc::x509;

void check_hostnames(const provider_context& ctx)
{
    auto verdict = [](result<bool> match) {
        if (!match && match.error().code == errc::invalid_argument) return 'I';
        if (!match && (match.error().code == certificate_errc::invalid_extension ||
            match.error().code == certificate_errc::invalid_encoding)) return 'E';
        return match.value() ? '1' : '0';
    };
    for (;;) {
        auto der = read_bytes("certificate");
        if (der.empty()) return;
        auto cert = certificate_loader::load(ctx, der).value();
        for (;;) {
            auto host = read_text("hostname");
            if (host.empty()) break;
            auto match = [&](auto... options) {
                return verdict(check_error_queue(ctx, [&] { return cert.matches_hostname(host, options...); }));
            };
            std::cout << "matches=" << match() << match(false) << match(true, false) << match(false, false) << std::endl;
        }
    }
}
