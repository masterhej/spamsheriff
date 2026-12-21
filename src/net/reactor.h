#pragma once

#include "net/platform_socket.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace spamsheriff::net {

// Dedicated non-blocking plane-2 reactor. It owns a private poll() thread and
// intentionally has no dependency on (or interaction with) Nuski's UI EventLoop.
class NetReactor final {
public:
    using Task = std::function<void()>;
    using FdCallback = std::function<void(NativeSocket fd, short revents)>;
    using WatchId = uint64_t;
    using TimerId = uint64_t;

    static constexpr short kEventRead = 0x0001;
    static constexpr short kEventWrite = 0x0004;

    NetReactor();
    ~NetReactor();

    NetReactor(const NetReactor&) = delete;
    NetReactor& operator=(const NetReactor&) = delete;

    bool start();
    void stop() noexcept;

    [[nodiscard]] bool isRunning() const noexcept;
    [[nodiscard]] bool isReactorThread() const noexcept;

    // Thread-safe cross-thread task submission. Tasks posted after shutdown has
    // begun are dropped rather than executed on a partially destroyed reactor.
    void post(Task task);

    // Watch mutation operations are always deferred onto the reactor thread,
    // including when invoked from a reactor callback. This makes them safe for
    // re-entrant socket-state callbacks used by c-ares and libcurl multi.
    [[nodiscard]] WatchId addWatch(NativeSocket fd, short events, FdCallback cb);
    void updateWatch(WatchId id, short events);
    void removeWatch(WatchId id);

    [[nodiscard]] TimerId callAfter(std::chrono::milliseconds delay, Task task);
    void cancelTimer(TimerId id);

    // Introspection used by focused tests and status surfaces.
    [[nodiscard]] size_t watchCountForTest() const;
    [[nodiscard]] size_t timerCountForTest() const;
    [[nodiscard]] uint64_t wakeupWriteCountForTest() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::net
