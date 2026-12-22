#pragma once

#ifndef _WIN32
#include <sys/socket.h>
#endif

#include <openssl/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace spamsheriff::net {

#ifdef _WIN32
// Avoid leaking <winsock2.h> / <windows.h> macros (e.g. IN, OUT) through public headers.
using NativeSocket = std::uintptr_t;
inline constexpr NativeSocket kInvalidSocket = ~static_cast<NativeSocket>(0);
#else
using NativeSocket = int;
inline constexpr NativeSocket kInvalidSocket = -1;
#endif

[[nodiscard]] bool isValidSocket(NativeSocket s) noexcept;
void closeSocket(NativeSocket& s) noexcept;
void shutdownSocket(NativeSocket s) noexcept;
[[nodiscard]] bool setSocketNonBlocking(NativeSocket s, bool enabled = true) noexcept;
[[nodiscard]] bool setSocketCloseOnExec(NativeSocket s) noexcept;
void setSocketNoSigPipe(NativeSocket s) noexcept;
[[nodiscard]] int lastSocketError() noexcept;
[[nodiscard]] bool isSocketWouldBlock(int err) noexcept;
[[nodiscard]] bool isSocketInProgress(int err) noexcept;
[[nodiscard]] bool isSocketInterrupted(int err) noexcept;
[[nodiscard]] std::string socketErrorMessage(int err);

[[nodiscard]] NativeSocket createNonBlockingTcpSocket(int family, std::string* error = nullptr);
// Numeric addresses only. Watch for write readiness, then check SO_ERROR.
[[nodiscard]] NativeSocket connectNonBlockingTcp(std::string_view ip, uint16_t port, std::string* error = nullptr);
[[nodiscard]] int socketPendingError(NativeSocket s) noexcept;

[[nodiscard]] bool parseIpv4Address(std::string_view ip, uint8_t out[4]) noexcept;
[[nodiscard]] bool parseIpv6Address(std::string_view ip, uint8_t out[16]) noexcept;
[[nodiscard]] std::string formatIpv4Address(const uint8_t in[4]);
[[nodiscard]] std::string formatIpv6Address(const uint8_t in[16]);

// The SSL object owns the BIO. The caller retains ownership of the socket.
[[nodiscard]] bool attachSslToSocket(void* ssl_ptr, NativeSocket s, std::string* error = nullptr);
// An explicit PEM or UTF-8 CA file takes precedence over all default trust sources.
[[nodiscard]] bool configureOpenSslTrust(
    SSL_CTX* ctx,
    std::string_view ca_file,
    std::string_view ca_pem,
    bool use_defaults,
    std::string* error = nullptr);
[[nodiscard]] bool createSocketPair(NativeSocket out[2], bool nonblocking,
                                    std::string* error = nullptr);

// One send/receive, capped at INT_MAX. On failure return -1 and save the native error.
int sendSocketBytes(NativeSocket s, const void* data, std::size_t len, int* out_err = nullptr) noexcept;
int recvSocketBytes(NativeSocket s, void* data, std::size_t len, int* out_err = nullptr) noexcept;

} // namespace spamsheriff::net
