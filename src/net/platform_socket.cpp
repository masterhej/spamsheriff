#include "net/platform_socket.h"

#include "core/paths.h"

#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mswsock.h>
#include <wincrypt.h>
#include <type_traits>
#ifdef _MSC_VER
#pragma comment(lib, "crypt32.lib")
#endif
static_assert(std::is_same_v<spamsheriff::net::NativeSocket, SOCKET>);
static_assert(spamsheriff::net::kInvalidSocket == INVALID_SOCKET);
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <climits>
#include <cstring>
#include <system_error>
#include <utility>

namespace spamsheriff::net {

bool isValidSocket(NativeSocket s) noexcept {
#ifdef _WIN32
    return s != kInvalidSocket;
#else
    return s >= 0;
#endif
}

void closeSocket(NativeSocket& s) noexcept {
    const auto fd = std::exchange(s, kInvalidSocket);
    if (isValidSocket(fd)) {
#ifdef _WIN32
        ::closesocket(fd);
#else
        ::close(fd);
#endif
    }
}

void shutdownSocket(NativeSocket s) noexcept {
    if (isValidSocket(s)) {
#ifdef _WIN32
        ::shutdown(s, SD_BOTH);
#else
        ::shutdown(s, SHUT_RDWR);
#endif
    }
}

bool setSocketNonBlocking(NativeSocket s, bool enabled) noexcept {
#ifdef _WIN32
    u_long mode = enabled ? 1UL : 0UL;
    return ::ioctlsocket(s, FIONBIO, &mode) == 0;
#else
    const int flags = ::fcntl(s, F_GETFL);
    return flags >= 0 && ::fcntl(s, F_SETFL, enabled ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0;
#endif
}

bool setSocketCloseOnExec(NativeSocket s) noexcept {
#ifdef _WIN32
    return ::SetHandleInformation(reinterpret_cast<HANDLE>(s), HANDLE_FLAG_INHERIT, 0) != 0;
#else
    const int flags = ::fcntl(s, F_GETFD);
    return flags >= 0 && ::fcntl(s, F_SETFD, flags | FD_CLOEXEC) == 0;
#endif
}

void setSocketNoSigPipe(NativeSocket s) noexcept {
#ifdef __APPLE__
    const int on = 1;
    (void)::setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#else
    (void)s;
#endif
}

int lastSocketError() noexcept {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

bool isSocketWouldBlock(int err) noexcept {
#ifdef _WIN32
    return err == WSAEWOULDBLOCK;
#else
    return err == EAGAIN || err == EWOULDBLOCK;
#endif
}

bool isSocketInProgress(int err) noexcept {
#ifdef _WIN32
    return err == WSAEINPROGRESS || err == WSAEALREADY || isSocketWouldBlock(err);
#else
    return err == EINPROGRESS || err == EALREADY || isSocketWouldBlock(err);
#endif
}

bool isSocketInterrupted(int err) noexcept {
#ifdef _WIN32
    return err == WSAEINTR;
#else
    return err == EINTR;
#endif
}

std::string socketErrorMessage(int err) {
    return std::system_category().message(err);
}

namespace {

template <typename Address> bool parseAddress(int family, std::string_view ip, uint8_t* out) noexcept {
    char text[INET6_ADDRSTRLEN]{};
    if (!out || ip.empty() || ip.size() >= sizeof(text) || ip.find('\0') != ip.npos) {
        return false;
    }
    std::memcpy(text, ip.data(), ip.size());
    Address addr{};
    if (::inet_pton(family, text, &addr) != 1) {
        return false;
    }
    std::memcpy(out, &addr, sizeof(addr));
    return true;
}

template <typename Address> std::string formatAddress(int family, const uint8_t* in) {
    if (!in) {
        return {};
    }
    Address addr{};
    std::memcpy(&addr, in, sizeof(addr));
    char text[INET6_ADDRSTRLEN]{};
    return ::inet_ntop(family, &addr, text, sizeof(text)) ? text : "";
}

bool fail(std::string* error, const std::string& message) {
    if (error) {
        *error = message;
    }
    return false;
}

#ifdef _WIN32
NativeSocket openTcpSocket(int family) noexcept {
    constexpr DWORD flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
    return ::WSASocketW(family, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, flags);
}

// AcceptEx lets us supply a socket created with NO_HANDLE_INHERIT. A plain
// accept followed by SetHandleInformation would race concurrent process creation.
int acceptLoopbackPeer(NativeSocket listener, NativeSocket peer) noexcept {
    GUID id = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX accept_ex = nullptr;
    DWORD bytes = 0;
    const int rc = ::WSAIoctl(
        listener,
        SIO_GET_EXTENSION_FUNCTION_POINTER,
        &id,
        sizeof(id),
        &accept_ex,
        sizeof(accept_ex),
        &bytes,
        nullptr,
        nullptr);
    if (rc != 0) {
        return lastSocketError();
    }
    if (!accept_ex) {
        return WSAEOPNOTSUPP;
    }
    constexpr DWORD address_size = sizeof(sockaddr_in) + 16;
    unsigned char addresses[2 * address_size]{};
    WSAOVERLAPPED operation{};
    operation.hEvent = ::WSACreateEvent();
    if (operation.hEvent == WSA_INVALID_EVENT) {
        return lastSocketError();
    }
    // The client is already connected. Wait only for acceptance, never for data.
    int code = 0;
    if (!accept_ex(listener, peer, addresses, 0, address_size, address_size, &bytes, &operation)) {
        code = lastSocketError();
        if (code == WSA_IO_PENDING) {
            DWORD flags = 0;
            code = ::WSAGetOverlappedResult(listener, &operation, &bytes, TRUE, &flags) ? 0 : lastSocketError();
        }
    }
    ::WSACloseEvent(operation.hEvent);
    if (code != 0) {
        return code;
    }
    const auto* context = reinterpret_cast<const char*>(&listener);
    if (::setsockopt(peer, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, context, sizeof(listener)) != 0) {
        return lastSocketError();
    }
    return 0;
}

bool loadWindowsRoots(SSL_CTX* ctx) {
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (!store) {
        return false;
    }
    HCERTSTORE roots = ::CertOpenSystemStoreW(0, L"ROOT");
    if (!roots) {
        return false;
    }
    bool loaded = false;
    PCCERT_CONTEXT cert = nullptr;
    while ((cert = ::CertEnumCertificatesInStore(roots, cert)) != nullptr) {
        if (!cert->pbCertEncoded || cert->cbCertEncoded > static_cast<DWORD>(LONG_MAX)) {
            continue;
        }
        const unsigned char* der = cert->pbCertEncoded;
        if (X509* x509 = d2i_X509(nullptr, &der, static_cast<long>(cert->cbCertEncoded))) {
            if (X509_STORE_add_cert(store, x509) == 1) {
                loaded = true;
            }
            X509_free(x509);
        }
    }
    ::CertCloseStore(roots, 0);
    // Duplicate or unsupported certificates must not affect the next SSL operation.
    ERR_clear_error();
    return loaded;
}

bool loopbackPair(NativeSocket out[2], std::string* error) {
    NativeSocket listener = openTcpSocket(AF_INET);
    auto failed = [&](int code) {
        closeSocket(listener);
        closeSocket(out[0]);
        closeSocket(out[1]);
        return fail(error, socketErrorMessage(code));
    };
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof(address);
    if (!isValidSocket(listener) ||
        ::bind(listener, reinterpret_cast<sockaddr*>(&address), size) != 0 ||
        ::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
        ::listen(listener, 1) != 0) {
        return failed(lastSocketError());
    }
    out[0] = openTcpSocket(AF_INET);
    sockaddr_in client{}, peer{};
    if (!isValidSocket(out[0]) || ::connect(out[0], reinterpret_cast<sockaddr*>(&address), size) != 0 ||
        ::getsockname(out[0], reinterpret_cast<sockaddr*>(&client), &size) != 0) {
        return failed(lastSocketError());
    }
    out[1] = openTcpSocket(AF_INET);
    if (!isValidSocket(out[1])) {
        return failed(lastSocketError());
    }
    if (const int code = acceptLoopbackPeer(listener, out[1]); code != 0) {
        return failed(code);
    }
    if (::getpeername(out[1], reinterpret_cast<sockaddr*>(&peer), &size) != 0) {
        return failed(lastSocketError());
    }
    closeSocket(listener);
    if (peer.sin_addr.s_addr != client.sin_addr.s_addr || peer.sin_port != client.sin_port) {
        return failed(WSAECONNABORTED);
    }
    const int on = 1;
    for (auto fd : {out[0], out[1]}) {
        if (::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&on),
                         sizeof(on)) != 0) {
            return failed(lastSocketError());
        }
    }
    return true;
}
#endif

} // namespace

NativeSocket createNonBlockingTcpSocket(int family, std::string* error) {
    core::initProcessRuntime();
#ifdef _WIN32
    NativeSocket s = openTcpSocket(family);
    const bool configured = isValidSocket(s);
#elif defined(SOCK_CLOEXEC)
    NativeSocket s = ::socket(family, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    const bool configured = isValidSocket(s);
#else
    NativeSocket s = ::socket(family, SOCK_STREAM, IPPROTO_TCP);
    const bool configured = isValidSocket(s) && setSocketCloseOnExec(s);
#endif
    if (!configured || !setSocketNonBlocking(s)) {
        const int code = lastSocketError();
        closeSocket(s);
        fail(error, socketErrorMessage(code));
        return kInvalidSocket;
    }
    setSocketNoSigPipe(s);
    return s;
}

NativeSocket connectNonBlockingTcp(std::string_view ip, uint16_t port, std::string* error) {
    auto connectAddress = [error](int family, const auto& address) {
        NativeSocket s = createNonBlockingTcpSocket(family, error);
        if (isValidSocket(s) && ::connect(s, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
            const int code = lastSocketError();
            if (!isSocketInProgress(code) && !isSocketInterrupted(code)) {
                closeSocket(s);
                fail(error, socketErrorMessage(code));
            }
        }
        return s;
    };
    sockaddr_in v4{};
    if (parseIpv4Address(ip, reinterpret_cast<uint8_t*>(&v4.sin_addr))) {
        v4.sin_family = AF_INET;
        v4.sin_port = htons(port);
        return connectAddress(AF_INET, v4);
    }
    sockaddr_in6 v6{};
    if (parseIpv6Address(ip, reinterpret_cast<uint8_t*>(&v6.sin6_addr))) {
        v6.sin6_family = AF_INET6;
        v6.sin6_port = htons(port);
        return connectAddress(AF_INET6, v6);
    }
    fail(error, "Invalid numeric TCP address");
    return kInvalidSocket;
}

int socketPendingError(NativeSocket s) noexcept {
    int code = 0;
#ifdef _WIN32
    int length = sizeof(code);
#else
    socklen_t length = sizeof(code);
#endif
    if (::getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&code), &length) != 0) {
        return lastSocketError();
    }
    return code;
}

bool parseIpv4Address(std::string_view ip, uint8_t out[4]) noexcept {
    return parseAddress<in_addr>(AF_INET, ip, out);
}

bool parseIpv6Address(std::string_view ip, uint8_t out[16]) noexcept {
    return parseAddress<in6_addr>(AF_INET6, ip, out);
}

std::string formatIpv4Address(const uint8_t in[4]) {
    return formatAddress<in_addr>(AF_INET, in);
}

std::string formatIpv6Address(const uint8_t in[16]) {
    return formatAddress<in6_addr>(AF_INET6, in);
}

bool attachSslToSocket(void* ssl_ptr, NativeSocket s, std::string* error) {
    if (!ssl_ptr || !isValidSocket(s)) {
        return fail(error, "Invalid SSL object or socket");
    }
#ifdef _WIN32
    if (s > static_cast<SOCKET>(INT_MAX)) {
        return fail(error, "Socket handle exceeds the OpenSSL BIO descriptor range");
    }
#endif
    BIO* bio = BIO_new_socket(static_cast<int>(s), BIO_NOCLOSE);
    if (!bio) {
        return fail(error, "BIO_new_socket failed");
    }
    SSL_set_bio(static_cast<SSL*>(ssl_ptr), bio, bio);
    return true;
}

bool configureOpenSslTrust(
    SSL_CTX* ctx,
    std::string_view ca_file,
    std::string_view ca_pem,
    bool use_defaults,
    std::string* error) {
    if (!ctx) {
        return fail(error, "Missing TLS context");
    }
    if (!ca_pem.empty()) {
        X509_STORE* store = SSL_CTX_get_cert_store(ctx);
        if (!store || ca_pem.size() > static_cast<std::size_t>(INT_MAX)) {
            return fail(error, "Invalid CA store or PEM size");
        }
        BIO* bio = BIO_new_mem_buf(ca_pem.data(), static_cast<int>(ca_pem.size()));
        if (!bio) {
            return fail(error, "BIO_new_mem_buf failed");
        }
        bool loaded = false;
        while (X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr)) {
            if (X509_STORE_add_cert(store, cert) == 1) {
                loaded = true;
            }
            X509_free(cert);
        }
        BIO_free(bio);
        ERR_clear_error();
        return loaded || fail(error, "no valid X509 certificates parsed from ca_pem");
    }
    if (!ca_file.empty()) {
        if (ca_file.find('\0') != ca_file.npos ||
            SSL_CTX_load_verify_file(ctx, std::string(ca_file).c_str()) != 1) {
            ERR_clear_error();
            return fail(error, "SSL_CTX_load_verify_file failed for configured CA file");
        }
        return true;
    }
    if (!use_defaults) {
        return fail(error, "No TLS trust source configured");
    }
    bool loaded = false;
    if (const auto bundle = core::resolveAssetPath("data/cacert.pem")) {
        loaded = SSL_CTX_load_verify_file(ctx, core::pathToUtf8(*bundle).c_str()) == 1;
    }
    loaded = (SSL_CTX_set_default_verify_paths(ctx) == 1) || loaded;
#ifdef _WIN32
    loaded = loadWindowsRoots(ctx) || loaded;
#endif
    ERR_clear_error();
    return loaded || fail(error, "Failed to load default TLS trust sources");
}

bool createSocketPair(NativeSocket out[2], bool nonblocking, std::string* error) {
    if (!out) {
        return fail(error, "Missing socket pair output");
    }
    out[0] = out[1] = kInvalidSocket;
#ifdef _WIN32
    core::initProcessRuntime();
    if (!loopbackPair(out, error)) {
        return false;
    }
#else
#ifdef SOCK_CLOEXEC
    constexpr int type = SOCK_STREAM | SOCK_CLOEXEC;
#else
    constexpr int type = SOCK_STREAM;
#endif
    if (::socketpair(AF_UNIX, type, 0, out) != 0) {
        return fail(error, socketErrorMessage(lastSocketError()));
    }
#endif
    for (auto fd : {out[0], out[1]}) {
        setSocketNoSigPipe(fd);
#if defined(_WIN32) || defined(SOCK_CLOEXEC)
        constexpr bool configured = true;
#else
        const bool configured = setSocketCloseOnExec(fd);
#endif
        if (!configured || (nonblocking && !setSocketNonBlocking(fd))) {
            const int code = lastSocketError();
            closeSocket(out[0]);
            closeSocket(out[1]);
            return fail(error, socketErrorMessage(code));
        }
    }
    return true;
}

int sendSocketBytes(NativeSocket s, const void* data, std::size_t len, int* out_err) noexcept {
#ifdef MSG_NOSIGNAL
    constexpr int flags = MSG_NOSIGNAL;
#else
    constexpr int flags = 0;
#endif
    const int size = static_cast<int>(std::min<std::size_t>(len, INT_MAX));
    const int rc = static_cast<int>(::send(s, static_cast<const char*>(data), size, flags));
    if (out_err) {
        *out_err = rc < 0 ? lastSocketError() : 0;
    }
    return rc;
}

int recvSocketBytes(NativeSocket s, void* data, std::size_t len, int* out_err) noexcept {
    const int size = static_cast<int>(std::min<std::size_t>(len, INT_MAX));
    const int rc = static_cast<int>(::recv(s, static_cast<char*>(data), size, 0));
    if (out_err) {
        *out_err = rc < 0 ? lastSocketError() : 0;
    }
    return rc;
}

} // namespace spamsheriff::net
