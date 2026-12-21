#include "net/platform_socket.h"

#ifdef _WIN32
#include <windows.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <openssl/ssl.h>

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

bool setSocketNonBlocking(NativeSocket s) noexcept {
#ifdef _WIN32
    u_long enabled = 1;
    return ::ioctlsocket(s, FIONBIO, &enabled) == 0;
#else
    const int flags = ::fcntl(s, F_GETFL);
    return flags >= 0 && ::fcntl(s, F_SETFL, flags | O_NONBLOCK) == 0;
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
bool loopbackPair(NativeSocket out[2], std::string* error) {
    NativeSocket listener = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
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
    out[0] = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in client{}, peer{};
    if (!isValidSocket(out[0]) || ::connect(out[0], reinterpret_cast<sockaddr*>(&address), size) != 0 ||
        ::getsockname(out[0], reinterpret_cast<sockaddr*>(&client), &size) != 0) {
        return failed(lastSocketError());
    }
    out[1] = ::accept(listener, reinterpret_cast<sockaddr*>(&peer), &size);
    if (!isValidSocket(out[1])) {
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

bool createSocketPair(NativeSocket out[2], bool nonblocking, std::string* error) {
    if (!out) {
        return fail(error, "Missing socket pair output");
    }
    out[0] = out[1] = kInvalidSocket;
#ifdef _WIN32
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
#ifdef _WIN32
        const bool configured =
            SetHandleInformation(reinterpret_cast<HANDLE>(fd), HANDLE_FLAG_INHERIT, 0) != 0;
#elif defined(SOCK_CLOEXEC)
        constexpr bool configured = true;
#else
        const bool configured = ::fcntl(fd, F_SETFD, FD_CLOEXEC) == 0;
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
