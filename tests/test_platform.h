#pragma once

#include "core/paths.h"
#include "net/platform_socket.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <psapi.h>
#ifdef IN
#undef IN
#endif
#ifdef OUT
#undef OUT
#endif
#ifdef ERROR
#undef ERROR
#endif
#else
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <string_view>
#include <utility>

namespace spamsheriff::test {

// Nonblocking DNS fixtures can stop and join their workers before closing
// sockets, including an idle UDP listener or a partially received TCP frame.
class LoopbackDnsSocket {
#ifdef _WIN32
    using Length = int;
#else
    using Length = socklen_t;
#endif
    net::NativeSocket socket_ = net::kInvalidSocket;
    uint16_t port_ = 0;

    static bool prepare(net::NativeSocket socket) {
#ifndef _WIN32
        if (::fcntl(socket, F_SETFD, FD_CLOEXEC) != 0) {
            return false;
        }
#endif
        net::setSocketNoSigPipe(socket);
        return net::setSocketNonBlocking(socket);
    }

    static bool prepareListener(net::NativeSocket socket, bool tcp) {
        if (!prepare(socket)) {
            return false;
        }
#ifdef _WIN32
        // A late reply to a closed DNS client must not poison the next recvfrom.
        BOOL reset = FALSE;
        DWORD returned = 0;
        return tcp || ::WSAIoctl(socket, SIO_UDP_CONNRESET, &reset, sizeof(reset),
                                 nullptr, 0, &returned, nullptr, nullptr) == 0;
#else
        const int reuse = 1;
        return !tcp || ::setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) == 0;
#endif
    }

public:
    // Bind UDP on a free port, or TCP on the specified companion UDP port.
    explicit LoopbackDnsSocket(uint16_t tcp_port = 0) {
        core::initProcessRuntime();
        socket_ = ::socket(AF_INET, tcp_port ? SOCK_STREAM : SOCK_DGRAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(tcp_port);
        Length len = sizeof(addr);
        if (!net::isValidSocket(socket_) || !prepareListener(socket_, tcp_port != 0) ||
            ::bind(socket_, reinterpret_cast<sockaddr*>(&addr), len) != 0 ||
            ::getsockname(socket_, reinterpret_cast<sockaddr*>(&addr), &len) != 0 ||
            (tcp_port && ::listen(socket_, 16) != 0)) {
            const auto error = net::lastSocketError();
            net::closeSocket(socket_);
            throw std::runtime_error("loopback DNS socket: " + net::socketErrorMessage(error));
        }
        port_ = ntohs(addr.sin_port);
    }

    ~LoopbackDnsSocket() { net::closeSocket(socket_); }
    LoopbackDnsSocket(const LoopbackDnsSocket&) = delete;
    LoopbackDnsSocket& operator=(const LoopbackDnsSocket&) = delete;

    [[nodiscard]] uint16_t port() const noexcept { return port_; }

    static bool retry(int error) {
        if (net::isSocketInterrupted(error)) {
            return true;
        }
        if (net::isSocketWouldBlock(error)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return true;
        }
        return false;
    }

    template <typename Respond>
    void serveUdp(const std::atomic<bool>& stopping, Respond respond) const {
        while (!stopping) {
            uint8_t buf[4096];
            sockaddr_in peer{};
            Length len = sizeof(peer);
            const auto n = ::recvfrom(socket_, reinterpret_cast<char*>(buf), sizeof(buf), 0,
                                      reinterpret_cast<sockaddr*>(&peer), &len);
            if (n < 0) {
                const int error = net::lastSocketError();
#ifdef _WIN32
                if (error == WSAECONNRESET) {
                    continue;
                }
#endif
                if (retry(error)) {
                    continue;
                }
                return;
            }
            const auto response = respond(std::vector<uint8_t>(buf, buf + n));
            if (!response.empty() && response.size() <= 65535U) {
                (void)::sendto(socket_, reinterpret_cast<const char*>(response.data()),
                               static_cast<int>(response.size()), 0,
                               reinterpret_cast<const sockaddr*>(&peer), len);
            }
        }
    }

    template <typename Serve>
    void serveTcp(const std::atomic<bool>& stopping, Serve serve) const {
        while (!stopping) {
            auto client = ::accept(socket_, nullptr, nullptr);
            if (!net::isValidSocket(client)) {
                if (retry(net::lastSocketError())) {
                    continue;
                }
                return;
            }
            if (prepare(client)) {
                serve(client);
            }
            net::closeSocket(client);
        }
    }
};

inline uint64_t currentPid() noexcept {
#ifdef _WIN32
    return ::GetCurrentProcessId();
#else
    return static_cast<uint64_t>(::getpid());
#endif
}

inline std::string utf8PathToString(const std::filesystem::path& path) {
    return core::pathToUtf8(path);
}

inline std::filesystem::path stringToUtf8Path(std::string_view utf8) {
    return core::utf8ToPath(utf8);
}

inline bool setEnvVar(const std::string& name, const std::string& value) {
    if (name.empty() || name.find('=') != name.npos || name.find('\0') != name.npos ||
        value.find('\0') != value.npos) {
        return false;
    }
#ifdef _WIN32
    return ::_wputenv_s(stringToUtf8Path(name).c_str(), stringToUtf8Path(value).c_str()) == 0;
#else
    return ::setenv(name.c_str(), value.c_str(), 1) == 0;
#endif
}

inline bool unsetEnvVar(const std::string& name) {
#ifdef _WIN32
    return setEnvVar(name, "");
#else
    return name.find('\0') == name.npos && ::unsetenv(name.c_str()) == 0;
#endif
}

class ScopedEnvVar {
public:
    ScopedEnvVar(std::string name, std::optional<std::string> value) : name_(std::move(name)) {
#ifdef _WIN32
        if (const auto* prior = ::_wgetenv(stringToUtf8Path(name_).c_str())) {
            old_ = utf8PathToString(prior);
        }
#else
        if (const auto* prior = std::getenv(name_.c_str())) {
            old_ = prior;
        }
#endif
        changed_ = value ? setEnvVar(name_, *value) : unsetEnvVar(name_);
    }

    ScopedEnvVar(std::string name, const char* value)
        : ScopedEnvVar(std::move(name), value ? std::optional<std::string>(value) : std::nullopt) {}

    ~ScopedEnvVar() {
        if (changed_) {
            if (old_) {
                setEnvVar(name_, *old_);
            } else {
                unsetEnvVar(name_);
            }
        }
    }

    ScopedEnvVar(const ScopedEnvVar&) = delete;
    ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;

private:
    std::string name_;
    std::optional<std::string> old_;
    bool changed_ = false;
};

inline std::string pythonExecutable() {
#ifdef SPAMSHERIFF_PYTHON_EXE
    return SPAMSHERIFF_PYTHON_EXE;
#elif defined(_WIN32)
    return "python";
#else
    return "python3";
#endif
}

inline double peakMemoryMiB() noexcept {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    return ::GetProcessMemoryInfo(::GetCurrentProcess(), &counters, counters.cb)
               ? static_cast<double>(counters.PeakWorkingSetSize) / (1024.0 * 1024.0)
               : 0.0;
#else
    rusage usage{};
    if (::getrusage(RUSAGE_SELF, &usage) != 0) {
        return 0.0;
    }
#ifdef __APPLE__
    return static_cast<double>(usage.ru_maxrss) / (1024.0 * 1024.0);
#else
    return static_cast<double>(usage.ru_maxrss) / 1024.0;
#endif
#endif
}

inline std::size_t openDescriptorCount() {
#ifdef _WIN32
    DWORD count = 0;
    return ::GetProcessHandleCount(::GetCurrentProcess(), &count) ? count : 0;
#else
#ifdef __APPLE__
    constexpr auto directory = "/dev/fd";
#else
    constexpr auto directory = "/proc/self/fd";
#endif
    std::error_code ec;
    std::size_t count = 0;
    for (std::filesystem::directory_iterator it(directory, ec), end; !ec && it != end;
         it.increment(ec)) {
        ++count;
    }
    // Exclude the descriptor held by the iterator.
    return ec || !count ? 0 : count - 1;
#endif
}

} // namespace spamsheriff::test
