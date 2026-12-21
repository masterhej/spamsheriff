#include "net/reactor.h"

#include "core/paths.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <fcntl.h>
#include <unistd.h>

namespace spamsheriff::net {
namespace {

thread_local const void* t_reactor_impl = nullptr;

void setNonBlockingCloExec(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int fd_flags = ::fcntl(fd, F_GETFD, 0);
    if (fd_flags >= 0) {
        (void)::fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
    }
}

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

short fromPollEvents(short events) {
    short out = 0;
    if ((events & (POLLIN | POLLHUP | POLLERR)) != 0) {
        out |= NetReactor::kEventRead;
    }
    if ((events & POLLOUT) != 0) {
        out |= NetReactor::kEventWrite;
    }
    if ((events & POLLNVAL) != 0) {
        out |= NetReactor::kEventRead;
    }
    return out;
}

} // namespace

struct NetReactor::Impl {
    struct Watch {
        int fd = -1;
        short events = 0;
        FdCallback cb;
    };

    struct Timer {
        TimerId id = 0;
        std::chrono::steady_clock::time_point due;
        Task task;
    };

    int wake_read = -1;
    int wake_write = -1;
    std::atomic<bool> running{false};
    std::atomic<bool> stop_requested{false};
    std::atomic<bool> accepting{true};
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

    Impl() {
        int fds[2] = {-1, -1};
        if (::pipe2(fds, O_CLOEXEC | O_NONBLOCK) != 0) {
            throw std::runtime_error("failed to create NetReactor wakeup pipe: " + std::string(std::strerror(errno)));
        }
        wake_read = fds[0];
        wake_write = fds[1];
        setNonBlockingCloExec(wake_read);
        setNonBlockingCloExec(wake_write);
    }

    ~Impl() {
        closeWakePipe();
    }

    void closeWakePipe() noexcept {
        std::lock_guard<std::mutex> lock(queue_mu);
        if (wake_read >= 0) {
            ::close(wake_read);
            wake_read = -1;
        }
        if (wake_write >= 0) {
            ::close(wake_write);
            wake_write = -1;
        }
    }

    void wakeupLocked() noexcept {
        if (wake_write < 0) {
            return;
        }
        const uint8_t byte = 1;
        ssize_t rc = 0;
        do {
            rc = ::write(wake_write, &byte, 1);
        } while (rc < 0 && errno == EINTR);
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
        wakeupLocked();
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

    void addWatchNow(WatchId id, int fd, short events, FdCallback cb) {
        Watch watch;
        watch.fd = fd;
        watch.events = events;
        watch.cb = std::move(cb);
        watches.emplace(id, std::move(watch));
        watch_count.store(watches.size(), std::memory_order_release);
        wakeup();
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
        wakeup();
    }

    void cancelTimerNow(TimerId id) {
        for (auto it = timers.begin(); it != timers.end(); ++it) {
            if (it->second.id == id) {
                timers.erase(it);
                timer_count.store(timers.size(), std::memory_order_release);
                return;
            }
        }
        // Timer has not been inserted yet (queued via callAfter); suppress insertion.
        cancelled_timers.insert(id);
    }

    int runDueTimers() {
        int ran = 0;
        const auto now = std::chrono::steady_clock::now();
        while (!timers.empty() && timers.begin()->first.first <= now) {
            Timer timer = std::move(timers.begin()->second);
            timers.erase(timers.begin());
            timer_count.store(timers.size(), std::memory_order_release);
            if (cancelled_timers.erase(timer.id) > 0U) {
                continue;
            }
            if (timer.task) {
                timer.task();
            }
            ++ran;
        }
        cancelled_timers.clear();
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

    void drainWakeupPipe() {
        uint8_t buf[128];
        for (;;) {
            const ssize_t n = ::read(wake_read, buf, sizeof(buf));
            if (n > 0) {
                if (n < static_cast<ssize_t>(sizeof(buf))) {
                    continue;
                }
                continue;
            }
            if (n < 0 && errno == EINTR) {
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

            std::vector<pollfd> pfds;
            std::vector<WatchId> watch_ids;
            pfds.reserve(watches.size() + 1U);
            watch_ids.reserve(watches.size());

            pollfd wake_pfd{};
            wake_pfd.fd = wake_read;
            wake_pfd.events = POLLIN;
            pfds.push_back(wake_pfd);

            for (const auto& [id, watch] : watches) {
                if (watch.fd < 0 || watch.events == 0) {
                    continue;
                }
                pollfd pfd{};
                pfd.fd = watch.fd;
                pfd.events = toPollEvents(watch.events);
                pfds.push_back(pfd);
                watch_ids.push_back(id);
            }

            const int timeout_ms = computePollTimeoutMs();
            int rc = 0;
            do {
                rc = ::poll(pfds.data(), static_cast<nfds_t>(pfds.size()), timeout_ms);
            } while (rc < 0 && errno == EINTR && !stop_requested.load(std::memory_order_acquire));

            if (rc > 0) {
                if ((pfds[0].revents & POLLIN) != 0) {
                    drainWakeupPipe();
                }

                struct ReadyWatch {
                    WatchId id = 0;
                    int fd = -1;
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
                    item.revents = fromPollEvents(pfds[i].revents);
                    item.cb = it->second.cb;
                    ready.push_back(std::move(item));
                }

                for (auto& item : ready) {
                    if (item.cb) {
                        item.cb(item.fd, item.revents);
                    }
                }
            }
        }

        // Complete work that was already accepted before shutdown, then drop
        // every watch/timer callback owned by the reactor before thread exit.
        runTasks();
        runDueTimers();
        watches.clear();
        timers.clear();
        watch_count.store(0, std::memory_order_release);
        timer_count.store(0, std::memory_order_release);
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
    core::initProcessRuntime();
    auto impl = impl_;
    std::lock_guard<std::mutex> lock(impl->lifecycle_mu);
    if (impl->thread.joinable()) {
        return impl->running.load(std::memory_order_acquire);
    }
    impl->stop_requested.store(false, std::memory_order_release);
    impl->accepting.store(true, std::memory_order_release);
    impl->thread = std::thread([impl]() { impl->loop(); });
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
        impl->accepting.store(false, std::memory_order_release);
        impl->stop_requested.store(true, std::memory_order_release);
        impl->wakeup();

        std::lock_guard<std::mutex> lock(impl->lifecycle_mu);
        if (impl->thread.joinable()) {
            if (std::this_thread::get_id() == impl->thread.get_id()) {
                // Joining ourselves is undefined. This path is not a supported
                // shutdown pattern; detach so process teardown cannot terminate.
                impl->thread.detach();
            } else {
                impl->thread.join();
                impl->closeWakePipe();
            }
        } else {
            impl->closeWakePipe();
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

NetReactor::WatchId NetReactor::addWatch(int fd, short events, FdCallback cb) {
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
    if (impl->running.load(std::memory_order_acquire) && t_reactor_impl == impl.get()) {
        impl->cancelTimerNow(id);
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
