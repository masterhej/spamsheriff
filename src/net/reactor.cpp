#include "net/reactor.h"

#include "core/paths.h"

#include <algorithm>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#ifdef _WIN32
#include <winsock2.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#endif

namespace spamsheriff::net {
namespace {

thread_local const void* t_reactor_impl = nullptr;

#ifdef _WIN32
using PollFd = WSAPOLLFD;
#else
using PollFd = pollfd;

bool setNonBlockingCloExec(int fd) {
    const int flags = ::fcntl(fd, F_GETFL);
    const int fd_flags = ::fcntl(fd, F_GETFD);
    return flags >= 0 && fd_flags >= 0 && ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 &&
           ::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC) == 0;
}
#endif

short toPollEvents(short events) {
    short out = 0;
    if ((events & NetReactor::kEventRead) != 0) {
        out |= static_cast<short>(POLLIN);
    }
    if ((events & NetReactor::kEventWrite) != 0) {
        out |= static_cast<short>(POLLOUT);
    }
    return out;
}

short fromPollEvents(const PollFd& pfd) {
    short out = 0;
    if ((pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) != 0) {
        out |= NetReactor::kEventRead;
    }
    // A failed connect can complete without POLLOUT. Let the writer check SO_ERROR.
    if ((pfd.revents & POLLOUT) != 0 ||
        ((pfd.events & POLLOUT) != 0 && (pfd.revents & (POLLERR | POLLHUP)) != 0)) {
        out |= NetReactor::kEventWrite;
    }
    return out;
}

} // namespace

struct NetReactor::Impl {
    struct Watch {
        NativeSocket fd = kInvalidSocket;
        short events = 0;
        FdCallback cb;
    };

    struct Timer {
        TimerId id = 0;
        std::chrono::steady_clock::time_point due;
        Task task;
    };

    NativeSocket wake_read = kInvalidSocket;
    NativeSocket wake_write = kInvalidSocket;
    std::atomic<bool> running{false};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> accepting{false};
    std::atomic<uint64_t> next_watch_id{1};
    std::atomic<uint64_t> next_timer_id{1};
    std::atomic<size_t> watch_count{0};
    std::atomic<size_t> timer_count{0};
    std::atomic<uint64_t> wakeup_writes{0};

    mutable std::mutex queue_mu;
    std::deque<Task> queue;

    std::mutex lifecycle_mu;
    std::thread thread;
    std::mutex startup_mu;
    std::condition_variable startup_cv;

    // The members below are owned exclusively by the reactor thread.
    std::unordered_map<WatchId, Watch> watches;
    std::map<std::pair<std::chrono::steady_clock::time_point, TimerId>, Timer> timers;
    std::unordered_set<TimerId> cancelled_timers;

    void openWakeup() {
        core::initProcessRuntime();
        NativeSocket fds[2] = {kInvalidSocket, kInvalidSocket};
#ifdef _WIN32
        std::string error;
        if (!createSocketPair(fds, true, &error)) {
            throw std::runtime_error("failed to create NetReactor wakeup sockets: " + error);
        }
#else
        if (::pipe(fds) != 0 || !setNonBlockingCloExec(fds[0]) || !setNonBlockingCloExec(fds[1])) {
            const int code = lastSocketError();
            closeSocket(fds[0]);
            closeSocket(fds[1]);
            throw std::runtime_error("failed to create NetReactor wakeup pipe: " + socketErrorMessage(code));
        }
#endif
        wake_read = fds[0];
        wake_write = fds[1];
    }

    ~Impl() {
        // A reactor destroyed inside its callback releases its final reference
        // on this thread after loop() has finished.
        if (thread.joinable()) {
            thread.detach();
        }
        closeWakeup();
    }

    void closeWakeup() noexcept {
        std::lock_guard<std::mutex> lock(queue_mu);
        closeSocket(wake_read);
        closeSocket(wake_write);
    }

    void wakeupLocked() noexcept {
        if (!isValidSocket(wake_write)) {
            return;
        }
        const uint8_t byte = 1;
        int rc = 0;
        int code = 0;
        do {
#ifdef _WIN32
            rc = sendSocketBytes(wake_write, &byte, 1, &code);
#else
            rc = static_cast<int>(::write(wake_write, &byte, 1));
            code = rc < 0 ? lastSocketError() : 0;
#endif
        } while (rc < 0 && isSocketInterrupted(code));
        if (rc == 1) {
            wakeup_writes.fetch_add(1, std::memory_order_relaxed);
        }
    }

    void wakeup() noexcept {
        std::lock_guard<std::mutex> lock(queue_mu);
        wakeupLocked();
    }

    void enqueue(Task task) {
        if (!accepting.load(std::memory_order_acquire)) {
            return;
        }
        std::lock_guard<std::mutex> lock(queue_mu);
        if (!accepting.load(std::memory_order_acquire)) {
            return;
        }
        queue.push_back(std::move(task));
        // The reactor drains the whole queue on each wakeup.
        if (queue.size() == 1U) {
            wakeupLocked();
        }
    }

    std::vector<Task> drainQueue() {
        std::deque<Task> local;
        {
            std::lock_guard<std::mutex> lock(queue_mu);
            local.swap(queue);
        }
        return std::vector<Task>(
            std::make_move_iterator(local.begin()),
            std::make_move_iterator(local.end()));
    }

    void runTasks() {
        auto tasks = drainQueue();
        for (auto& task : tasks) {
            if (task) {
                task();
            }
        }
    }

    void addWatchNow(WatchId id, NativeSocket fd, short events, FdCallback cb) {
        Watch watch;
        watch.fd = fd;
        watch.events = events;
        watch.cb = std::move(cb);
        watches.emplace(id, std::move(watch));
        watch_count.store(watches.size(), std::memory_order_release);
    }

    void updateWatchNow(WatchId id, short events) {
        auto it = watches.find(id);
        if (it != watches.end()) {
            it->second.events = events;
        }
    }

    void removeWatchNow(WatchId id) {
        watches.erase(id);
        watch_count.store(watches.size(), std::memory_order_release);
    }

    void addTimerNow(TimerId id, std::chrono::milliseconds delay, Task task) {
        if (cancelled_timers.erase(id) > 0U) {
            return;
        }
        Timer timer;
        timer.id = id;
        timer.due = std::chrono::steady_clock::now() + std::max<std::chrono::milliseconds>(delay, std::chrono::milliseconds(0));
        timer.task = std::move(task);
        timers.emplace(std::make_pair(timer.due, id), std::move(timer));
        timer_count.store(timers.size(), std::memory_order_release);
    }

    bool cancelTimerNow(TimerId id) {
        for (auto it = timers.begin(); it != timers.end(); ++it) {
            if (it->second.id == id) {
                timers.erase(it);
                timer_count.store(timers.size(), std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    int runDueTimers() {
        int ran = 0;
        const auto now = std::chrono::steady_clock::now();
        while (!timers.empty() && timers.begin()->first.first <= now &&
               !stop_requested.load(std::memory_order_acquire)) {
            Timer timer = std::move(timers.begin()->second);
            timers.erase(timers.begin());
            timer_count.store(timers.size(), std::memory_order_release);
            if (timer.task) {
                timer.task();
            }
            ++ran;
        }
        return ran;
    }

    int computePollTimeoutMs() const {
        if (timers.empty()) {
            return 1000;
        }
        const auto now = std::chrono::steady_clock::now();
        const auto due = timers.begin()->first.first;
        if (due <= now) {
            return 0;
        }
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(due - now).count();
        return static_cast<int>(std::clamp<int64_t>(ms, 1, 1000));
    }

    void drainWakeup() {
        uint8_t buf[128];
        for (;;) {
#ifdef _WIN32
            int code = 0;
            const int n = recvSocketBytes(wake_read, buf, sizeof(buf), &code);
#else
            const auto n = ::read(wake_read, buf, sizeof(buf));
            const int code = n < 0 ? lastSocketError() : 0;
#endif
            if (n > 0 || (n < 0 && isSocketInterrupted(code))) {
                continue;
            }
            break;
        }
    }

    void loop() {
        t_reactor_impl = this;
        running.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(startup_mu);
        }
        startup_cv.notify_all();

        for (;;) {
            runTasks();
            runDueTimers();

            if (stop_requested.load(std::memory_order_acquire)) {
                break;
            }

            std::vector<PollFd> pfds;
            std::vector<WatchId> watch_ids;
            pfds.reserve(watches.size() + 1U);
            watch_ids.reserve(watches.size());

            PollFd wake_pfd{};
            wake_pfd.fd = wake_read;
            wake_pfd.events = POLLIN;
            pfds.push_back(wake_pfd);

            for (const auto& [id, watch] : watches) {
                if (!isValidSocket(watch.fd) || watch.events == 0) {
                    continue;
                }
                PollFd pfd{};
                pfd.fd = watch.fd;
                pfd.events = toPollEvents(watch.events);
                pfds.push_back(pfd);
                watch_ids.push_back(id);
            }

            const int timeout_ms = computePollTimeoutMs();
            int rc = 0;
            do {
#ifdef _WIN32
                rc = ::WSAPoll(pfds.data(), static_cast<ULONG>(pfds.size()), timeout_ms);
#else
                rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
#endif
            } while (rc < 0 && isSocketInterrupted(lastSocketError()) &&
                     !stop_requested.load(std::memory_order_acquire));

            if (rc > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    drainWakeup();
                }

                struct ReadyWatch {
                    WatchId id = 0;
                    NativeSocket fd = kInvalidSocket;
                    short revents = 0;
                    FdCallback cb;
                };
                std::vector<ReadyWatch> ready;
                for (size_t i = 1; i < pfds.size(); ++i) {
                    if (pfds[i].revents == 0) {
                        continue;
                    }
                    const WatchId id = watch_ids[i - 1U];
                    auto it = watches.find(id);
                    if (it == watches.end()) {
                        continue;
                    }
                    ReadyWatch item;
                    item.id = id;
                    item.fd = pfds[i].fd;
                    item.revents = fromPollEvents(pfds[i]);
                    item.cb = it->second.cb;
                    ready.push_back(std::move(item));
                }

                for (auto& item : ready) {
                    if (stop_requested.load(std::memory_order_acquire)) {
                        break;
                    }
                    if (item.cb) {
                        item.cb(item.fd, item.revents);
                    }
                }
            }
        }

        // Complete work that was already accepted before shutdown, then drop
        // every watch/timer callback owned by the reactor before thread exit.
        runTasks();
        watches.clear();
        timers.clear();
        cancelled_timers.clear();
        watch_count.store(0, std::memory_order_release);
        timer_count.store(0, std::memory_order_release);
        closeWakeup();
        running.store(false, std::memory_order_release);
        t_reactor_impl = nullptr;
    }
};

NetReactor::NetReactor()
    : impl_(std::make_shared<Impl>()) {
    start();
}

NetReactor::~NetReactor() {
    stop();
}

bool NetReactor::start() {
    auto impl = impl_;
    if (isReactorThread()) {
        return !impl->stop_requested.load(std::memory_order_acquire);
    }
    std::lock_guard<std::mutex> lock(impl->lifecycle_mu);
    if (impl->thread.joinable()) {
        if (!impl->stop_requested.load(std::memory_order_acquire)) {
            return impl->running.load(std::memory_order_acquire);
        }
        impl->thread.join();
    }
    impl->openWakeup();
    impl->stop_requested.store(false, std::memory_order_release);
    impl->accepting.store(true, std::memory_order_release);
    try {
        impl->thread = std::thread([impl]() { impl->loop(); });
    } catch (...) {
        impl->accepting.store(false, std::memory_order_release);
        impl->closeWakeup();
        throw;
    }
    std::unique_lock<std::mutex> startup_lock(impl->startup_mu);
    return impl->startup_cv.wait_for(startup_lock, std::chrono::seconds(2), [&]() {
        return impl->running.load(std::memory_order_acquire);
    });
}

void NetReactor::stop() noexcept {
    auto impl = impl_;
    if (!impl) {
        return;
    }
    try {
        if (isReactorThread()) {
            // Let an external stop/start join this thread after callbacks unwind.
            impl->accepting.store(false, std::memory_order_release);
            impl->stop_requested.store(true, std::memory_order_release);
            return;
        }
        std::lock_guard<std::mutex> lock(impl->lifecycle_mu);
        impl->accepting.store(false, std::memory_order_release);
        impl->stop_requested.store(true, std::memory_order_release);
        impl->wakeup();
        if (impl->thread.joinable()) {
            impl->thread.join();
        }
    } catch (...) {
        // stop() is deliberately noexcept.
    }
}

bool NetReactor::isRunning() const noexcept {
    return impl_ && impl_->running.load(std::memory_order_acquire);
}

bool NetReactor::isReactorThread() const noexcept {
    return impl_ && t_reactor_impl == impl_.get();
}

void NetReactor::post(Task task) {
    if (impl_) {
        impl_->enqueue(std::move(task));
    }
}

NetReactor::WatchId NetReactor::addWatch(NativeSocket fd, short events, FdCallback cb) {
    const WatchId id = impl_->next_watch_id.fetch_add(1, std::memory_order_relaxed);
    auto impl = impl_;
    impl->enqueue([impl, id, fd, events, cb = std::move(cb)]() mutable {
        impl->addWatchNow(id, fd, events, std::move(cb));
    });
    return id;
}

void NetReactor::updateWatch(WatchId id, short events) {
    auto impl = impl_;
    impl->enqueue([impl, id, events]() { impl->updateWatchNow(id, events); });
}

void NetReactor::removeWatch(WatchId id) {
    auto impl = impl_;
    impl->enqueue([impl, id]() { impl->removeWatchNow(id); });
}

NetReactor::TimerId NetReactor::callAfter(std::chrono::milliseconds delay, Task task) {
    const TimerId id = impl_->next_timer_id.fetch_add(1, std::memory_order_relaxed);
    auto impl = impl_;
    impl->enqueue([impl, id, delay, task = std::move(task)]() mutable {
        impl->addTimerNow(id, delay, std::move(task));
    });
    return id;
}

void NetReactor::cancelTimer(TimerId id) {
    auto impl = impl_;
    if (isReactorThread()) {
        if (!impl->cancelTimerNow(id)) {
            // Insertion can still be in this batch or the next one. Retire
            // the marker behind it, even when the timer already fired.
            impl->cancelled_timers.insert(id);
            impl->enqueue([impl, id]() { impl->cancelled_timers.erase(id); });
        }
        return;
    }
    impl->enqueue([impl, id]() { impl->cancelTimerNow(id); });
}

size_t NetReactor::watchCountForTest() const {
    return impl_ ? impl_->watch_count.load(std::memory_order_acquire) : 0U;
}

size_t NetReactor::timerCountForTest() const {
    return impl_ ? impl_->timer_count.load(std::memory_order_acquire) : 0U;
}

uint64_t NetReactor::wakeupWriteCountForTest() const noexcept {
    return impl_ ? impl_->wakeup_writes.load(std::memory_order_relaxed) : 0U;
}

} // namespace spamsheriff::net
