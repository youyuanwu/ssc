#pragma once

namespace ssc::x509::detail {

extern "C++" {

struct close_store {
    void operator()(HCERTSTORE store) const noexcept { CertCloseStore(store, 0); }
};

using store_handle = std::unique_ptr<void, close_store>;

store_ptr adopt_system_store(provider_context ctx, store_handle store, open_mode mode);

}

}
