module;
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <schannel.h>

export module ssc.tests.schannel;
import std;
import ssc.tls.schannel;

export namespace ssc::tests {

struct schannel_endpoint {
    CtxtHandle handle{};
    bool started = false, complete = false;
    schannel_endpoint() = default;
    schannel_endpoint(const schannel_endpoint&) = delete;
    schannel_endpoint& operator=(const schannel_endpoint&) = delete;
    ~schannel_endpoint() { if (started) DeleteSecurityContext(&handle); }

    bytes step(CredHandle* credential, bool client, bool mutual, bytes input, std::string_view host = "service.test")
    {
        SecBuffer incoming[]{{static_cast<ULONG>(input.size()), SECBUFFER_TOKEN, input.data()}, {}};
        SecBufferDesc in{SECBUFFER_VERSION, 2, incoming};
        SecBuffer outgoing{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc out{SECBUFFER_VERSION, 1, &outgoing};
        ULONG attributes = 0;
        TimeStamp expiry{};
        std::wstring target(host.begin(), host.end());
        auto previous = started ? &handle : nullptr;
        auto status = client ?
            InitializeSecurityContextW(credential, previous, target.data(), ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY |
                ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, SECURITY_NATIVE_DREP,
                started ? &in : nullptr, 0, &handle, &out, &attributes, &expiry) :
            AcceptSecurityContext(credential, previous, &in, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY |
                ASC_REQ_ALLOCATE_MEMORY | (mutual ? ASC_REQ_MUTUAL_AUTH : 0), SECURITY_NATIVE_DREP,
                &handle, &out, &attributes, &expiry);
        std::unique_ptr<void, decltype(&FreeContextBuffer)> token(outgoing.pvBuffer, FreeContextBuffer);
        if (status != SEC_E_OK && status != SEC_I_CONTINUE_NEEDED) {
            throw std::system_error(status, std::system_category(), client ? "InitializeSecurityContext" : "AcceptSecurityContext");
        }
        started = true;
        complete = status == SEC_E_OK;
        if (incoming[1].BufferType == SECBUFFER_EXTRA) throw std::runtime_error("Unexpected extra handshake token");
        auto data = static_cast<std::byte*>(token.get());
        if (!outgoing.cbBuffer) return {};
        return bytes(data, data + outgoing.cbBuffer);
    }

    bytes encrypt_byte()
    {
        SecPkgContext_StreamSizes sizes{};
        auto status = QueryContextAttributesW(&handle, SECPKG_ATTR_STREAM_SIZES, &sizes);
        if (status) throw std::system_error(status, std::system_category(), "SSPI stream sizes");
        bytes record(sizes.cbHeader + 1 + sizes.cbTrailer);
        record[sizes.cbHeader] = std::byte{42};
        SecBuffer parts[]{{sizes.cbHeader, SECBUFFER_STREAM_HEADER, record.data()},
            {1, SECBUFFER_DATA, record.data() + sizes.cbHeader},
            {sizes.cbTrailer, SECBUFFER_STREAM_TRAILER, record.data() + sizes.cbHeader + 1}, {}};
        SecBufferDesc message{SECBUFFER_VERSION, 4, parts};
        status = EncryptMessage(&handle, 0, &message, 0);
        if (status) throw std::system_error(status, std::system_category(), "EncryptMessage");
        record.resize(parts[0].cbBuffer + parts[1].cbBuffer + parts[2].cbBuffer);
        return record;
    }
};

}
