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
    CredHandle* credential;
    ULONG flags;
    std::wstring target;
    CtxtHandle storage{};
    CtxtHandle& handle;
    bool started = false, complete = false;
    schannel_endpoint(const tls::schannel::binding& binding, bool client, bool mutual)
        : credential(binding.native_handle()),
          flags(client ? ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION :
              ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | (mutual ? ASC_REQ_MUTUAL_AUTH : 0)),
          target(client ? L"service.test" : L""), handle(storage) {}
    explicit schannel_endpoint(const tls::schannel::verification_context& context)
        : credential(context.credential_handle()), flags(context.request_flags()),
          target(context.target_name()), handle(*context.native_handle()) {}
    schannel_endpoint(const schannel_endpoint&) = delete;
    schannel_endpoint& operator=(const schannel_endpoint&) = delete;
    ~schannel_endpoint() { if (started && &handle == &storage) DeleteSecurityContext(&handle); }

    bytes step(bytes input)
    {
        const bool client = !target.empty();
        SecBuffer incoming[]{{static_cast<ULONG>(input.size()), SECBUFFER_TOKEN, input.data()}, {}};
        SecBufferDesc in{SECBUFFER_VERSION, 2, incoming};
        SecBuffer outgoing{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc out{SECBUFFER_VERSION, 1, &outgoing};
        ULONG attributes = 0;
        TimeStamp expiry{};
        auto previous = started ? &handle : nullptr;
        auto status = client ?
            InitializeSecurityContextW(credential, previous, target.data(), flags | ISC_REQ_ALLOCATE_MEMORY, 0, SECURITY_NATIVE_DREP,
                started ? &in : nullptr, 0, &handle, &out, &attributes, &expiry) :
            AcceptSecurityContext(credential, previous, &in, flags | ASC_REQ_ALLOCATE_MEMORY, SECURITY_NATIVE_DREP,
                &handle, &out, &attributes, &expiry);
        std::unique_ptr<void, decltype(&FreeContextBuffer)> token(outgoing.pvBuffer, FreeContextBuffer);
        // Like SslStream, continue a CertificateRequest once without replaying the server flight.
        if (client && started && status == SEC_I_INCOMPLETE_CREDENTIALS && !input.empty() &&
            !outgoing.cbBuffer && incoming[1].BufferType != SECBUFFER_EXTRA) {
            return step({});
        }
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

    void receive_ticket(bytes record)
    {
        SecPkgContext_ConnectionInfo info{};
        auto status = QueryContextAttributesW(&handle, SECPKG_ATTR_CONNECTION_INFO, &info);
        if (status) throw std::system_error(status, std::system_category(), "SSPI connection info");
        if (info.dwProtocol != SP_PROT_TLS1_3_CLIENT) throw std::runtime_error("Unexpected final SSPI token");

        SecBuffer parts[4]{{static_cast<ULONG>(record.size()), SECBUFFER_DATA, record.data()}};
        SecBufferDesc message{SECBUFFER_VERSION, 4, parts};
        status = DecryptMessage(&handle, &message, 0, nullptr);
        if (status != SEC_I_RENEGOTIATE) throw std::system_error(status, std::system_category(), "TLS 1.3 ticket");
        // Schannel returns post-handshake messages as SECBUFFER_EXTRA for ISC.
        bytes extra;
        for (const auto& part : parts) {
            if (part.BufferType != SECBUFFER_EXTRA || !part.cbBuffer) continue;
            auto data = static_cast<const std::byte*>(part.pvBuffer);
            extra.assign(data, data + part.cbBuffer);
        }
        if (!step(std::move(extra)).empty() || !complete) throw std::runtime_error("Incomplete TLS 1.3 ticket");
    }

    bool resumed()
    {
        SecPkgContext_SessionInfo info{};
        auto status = QueryContextAttributesW(&handle, SECPKG_ATTR_SESSION_INFO, &info);
        if (status) throw std::system_error(status, std::system_category(), "SSPI session info");
        return (info.dwFlags & SSL_SESSION_RECONNECT) != 0;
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
