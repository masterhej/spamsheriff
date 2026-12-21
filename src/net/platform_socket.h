#pragma once

#ifdef _WIN32
#include <winsock2.h>
#endif

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace spamsheriff::net {

#ifdef _WIN32
using NativeSocket = SOCKET;
inline constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;
#else
using NativeSocket = int;
inline constexpr NativeSocket kInvalidSocket = -1;
#endif

[[nodiscard]] bool isValidSocket(NativeSocket s) noexcept;
void closeSocket(NativeSocket& s) noexcept;
void shutdownSocket(NativeSocket s) noexcept;
[[nodiscard]] bool setSocketNonBlocking(NativeSocket s) noexcept;
void setSocketNoSigPipe(NativeSocket s) noexcept;
[[nodiscard]] int lastSocketError() noexcept;
[[nodiscard]] bool isSocketWouldBlock(int err) noexcept;
[[nodiscard]] bool isSocketInProgress(int err) noexcept;
[[nodiscard]] bool isSocketInterrupted(int err) noexcept;
[[nodiscard]] std::string socketErrorMessage(int err);

[[nodiscard]] bool parseIpv4Address(std::string_view ip, uint8_t out[4]) noexcept;
[[nodiscard]] bool parseIpv6Address(std::string_view ip, uint8_t out[16]) noexcept;
[[nodiscard]] std::string formatIpv4Address(const uint8_t in[4]);
[[nodiscard]] std::string formatIpv6Address(const uint8_t in[16]);

// The SSL object owns the BIO. The caller retains ownership of the socket.
[[nodiscard]] bool attachSslToSocket(void* ssl_ptr, NativeSocket s, std::string* error = nullptr);
[[nodiscard]] bool createSocketPair(NativeSocket out[2], bool nonblocking,
                                    std::string* error = nullptr);

// One send/receive, capped at INT_MAX. On failure return -1 and save the native error.
int sendSocketBytes(NativeSocket s, const void* data, std::size_t len, int* out_err = nullptr) noexcept;
int recvSocketBytes(NativeSocket s, void* data, std::size_t len, int* out_err = nullptr) noexcept;

} // namespace spamsheriff::net
