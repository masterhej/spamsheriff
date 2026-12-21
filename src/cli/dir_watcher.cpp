#include "cli/dir_watcher.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <atomic>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <future>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>

namespace spamsheriff::cli {

namespace {

bool isEligibleFilename(std::string_view name) noexcept {
    if (name.empty() || name == "." || name == ".." || name == "processed") {
        return false;
    }
    if (name.front() == '.') {
        return false;
    }
    if (name.find('/') != std::string_view::npos || name.find('\0') != std::string_view::npos) {
        return false;
    }
    const std::string lower = core::toLowerAscii(name);
    return lower.ends_with(".eml") || lower.ends_with(".mbox");
}

void splitStemAndExt(std::string_view filename, std::string& stem, std::string& ext) {
    const std::size_t dot = filename.rfind('.');
    if (dot == std::string_view::npos || dot == 0U) {
        stem.assign(filename);
        ext.clear();
        return;
    }
    stem.assign(filename.substr(0, dot));
    ext.assign(filename.substr(dot));
}

bool sameTimespec(const struct timespec& a, const struct timespec& b) noexcept {
    return a.tv_sec == b.tv_sec && a.tv_nsec == b.tv_nsec;
}

void closeFd(int& fd) noexcept {
    if (fd >= 0) {
        ::close(fd);
        fd = -1;
    }
}

} // namespace

struct DirectoryWatcher::Impl : std::enable_shared_from_this<Impl> {
    struct PendingFile {
        int64_t last_size = -1;
        struct timespec last_mtime{};
        bool has_stat = false;
        net::NetReactor::TimerId timer_id = 0;
    };

    net::NetReactor& reactor;
    DirectoryWatcherOptions options;
    IngestCallback callback;

    std::mutex lifecycle_mu;
    std::atomic<bool> running{false};
    std::atomic<bool> stopping{false};

    // Reactor-thread-owned state
    int dir_fd = -1;
    int inotify_fd = -1;
    int watch_wd = -1;
    net::NetReactor::WatchId reactor_watch_id = 0;
    std::unordered_map<std::string, PendingFile> pending;

    // Metrics
    std::atomic<uint64_t> ingested_count{0};
    std::atomic<uint64_t> rejected_symlink_count{0};
    std::atomic<uint64_t> rejected_other_count{0};
    std::atomic<uint64_t> overflow_rescan_count{0};
    std::atomic<std::size_t> pending_count{0};

    Impl(net::NetReactor& r, DirectoryWatcherOptions opts, IngestCallback cb)
        : reactor(r), options(std::move(opts)), callback(std::move(cb)) {}

    ~Impl() {
        if (reactor_watch_id != 0) {
            if (reactor.isRunning()) {
                reactor.removeWatch(reactor_watch_id);
            }
            reactor_watch_id = 0;
        }
        closeFdsNow();
    }

    void closeFdsNow() noexcept {
        if (inotify_fd >= 0 && watch_wd >= 0) {
            (void)::inotify_rm_watch(inotify_fd, watch_wd);
            watch_wd = -1;
        }
        closeFd(inotify_fd);
        closeFd(dir_fd);
    }

    void updatePendingCount() noexcept {
        pending_count.store(pending.size(), std::memory_order_release);
    }

    void scheduleFileDebounce(const std::string& filename) {
        if (stopping.load(std::memory_order_acquire) || dir_fd < 0) {
            return;
        }
        if (!isEligibleFilename(filename)) {
            return;
        }

        // Capture current metadata without following symlinks.
        struct stat st{};
        const int stat_rc = ::fstatat(dir_fd, filename.c_str(), &st, AT_SYMLINK_NOFOLLOW);
        if (stat_rc != 0) {
            return;
        }
        if (S_ISLNK(st.st_mode)) {
            rejected_symlink_count.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (!S_ISREG(st.st_mode)) {
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        if (st.st_size < 0 || static_cast<std::size_t>(st.st_size) > options.max_file_bytes) {
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        auto& entry = pending[filename];
        if (entry.timer_id != 0) {
            reactor.cancelTimer(entry.timer_id);
            entry.timer_id = 0;
        }
        entry.last_size = static_cast<int64_t>(st.st_size);
        entry.last_mtime = st.st_mtim;
        entry.has_stat = true;
        updatePendingCount();

        std::weak_ptr<Impl> weak_self = shared_from_this();
        entry.timer_id = reactor.callAfter(options.debounce_ms, [weak_self, filename]() {
            if (auto self = weak_self.lock()) {
                self->onDebounceTimer(filename);
            }
        });
    }

    void onDebounceTimer(const std::string& filename) {
        if (stopping.load(std::memory_order_acquire) || dir_fd < 0) {
            return;
        }
        auto it = pending.find(filename);
        if (it == pending.end()) {
            return;
        }
        it->second.timer_id = 0;

        // Open strictly via openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK).
        int fd = -1;
        do {
            fd = ::openat(dir_fd, filename.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        } while (fd < 0 && errno == EINTR);

        if (fd < 0) {
            if (errno == ELOOP) {
                rejected_symlink_count.fetch_add(1, std::memory_order_relaxed);
            } else if (errno != ENOENT) {
                rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            }
            pending.erase(it);
            updatePendingCount();
            return;
        }

        struct stat st{};
        if (::fstat(fd, &st) != 0) {
            ::close(fd);
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            pending.erase(it);
            updatePendingCount();
            return;
        }

        if (!S_ISREG(st.st_mode)) {
            ::close(fd);
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            pending.erase(it);
            updatePendingCount();
            return;
        }

        if (st.st_size < 0 || static_cast<std::size_t>(st.st_size) > options.max_file_bytes) {
            ::close(fd);
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            pending.erase(it);
            updatePendingCount();
            return;
        }

        const int64_t cur_size = static_cast<int64_t>(st.st_size);
        if (!it->second.has_stat ||
            cur_size != it->second.last_size ||
            !sameTimespec(st.st_mtim, it->second.last_mtime)) {
            // File is still changing; reschedule quiescence debounce window.
            ::close(fd);
            it->second.last_size = cur_size;
            it->second.last_mtime = st.st_mtim;
            it->second.has_stat = true;
            std::weak_ptr<Impl> weak_self = shared_from_this();
            it->second.timer_id = reactor.callAfter(options.debounce_ms, [weak_self, filename]() {
                if (auto self = weak_self.lock()) {
                    self->onDebounceTimer(filename);
                }
            });
            return;
        }

        // File is quiescent: read bytes up to max_file_bytes + 1 to defend against TOCTOU growth.
        std::string raw_bytes;
        raw_bytes.reserve(static_cast<std::size_t>(cur_size));
        char buf[16384];
        bool oversize_or_err = false;
        for (;;) {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n > 0) {
                if (raw_bytes.size() + static_cast<std::size_t>(n) > options.max_file_bytes) {
                    oversize_or_err = true;
                    break;
                }
                raw_bytes.append(buf, static_cast<std::size_t>(n));
            } else if (n == 0) {
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                oversize_or_err = true;
                break;
            }
        }
        ::close(fd);

        pending.erase(it);
        updatePendingCount();

        if (oversize_or_err) {
            rejected_other_count.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        std::filesystem::path final_path = options.watch_dir / filename;
        if (options.move_to_processed) {
            auto moved = moveToProcessedAtomic(filename);
            if (!moved.has_value()) {
                rejected_other_count.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            final_path = std::move(*moved);
        }

        ingested_count.fetch_add(1, std::memory_order_relaxed);
        if (callback) {
            callback(std::move(final_path), std::move(raw_bytes), filename);
        }
    }

    std::optional<std::filesystem::path> moveToProcessedAtomic(const std::string& filename) {
        if (dir_fd < 0) {
            return std::nullopt;
        }

        if (::mkdirat(dir_fd, "processed", static_cast<mode_t>(0700)) != 0 && errno != EEXIST) {
            return std::nullopt;
        }

        const int processed_fd = ::openat(
            dir_fd,
            "processed",
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (processed_fd < 0) {
            return std::nullopt;
        }

        std::string stem;
        std::string ext;
        splitStemAndExt(filename, stem, ext);

        std::optional<std::filesystem::path> result;
        for (uint32_t suffix = 0; suffix < 100000U; ++suffix) {
            const std::string candidate = (suffix == 0U)
                ? filename
                : (stem + "-" + std::to_string(suffix) + ext);

            // Atomic collision-safe hard-link into processed/ (fails with EEXIST without overwriting).
            if (::linkat(dir_fd, filename.c_str(), processed_fd, candidate.c_str(), 0) == 0) {
                (void)::unlinkat(dir_fd, filename.c_str(), 0);
                result = options.watch_dir / "processed" / candidate;
                break;
            }
            if (errno == EEXIST) {
                continue;
            }
            if (errno == EXDEV || errno == EPERM || errno == EOPNOTSUPP) {
                // Fallback when filesystem disallows hard links: check existence then renameat.
                struct stat check_st{};
                if (::fstatat(processed_fd, candidate.c_str(), &check_st, AT_SYMLINK_NOFOLLOW) == 0) {
                    continue;
                }
                if (::renameat(dir_fd, filename.c_str(), processed_fd, candidate.c_str()) == 0) {
                    result = options.watch_dir / "processed" / candidate;
                }
                break;
            }
            break;
        }

        ::close(processed_fd);
        return result;
    }

    void rescanDirectory() {
        if (stopping.load(std::memory_order_acquire) || dir_fd < 0) {
            return;
        }
        const int dup_fd = ::fcntl(dir_fd, F_DUPFD_CLOEXEC, 0);
        if (dup_fd < 0) {
            return;
        }
        DIR* dir = ::fdopendir(dup_fd);
        if (dir == nullptr) {
            ::close(dup_fd);
            return;
        }
        ::rewinddir(dir);
        while (struct dirent* ent = ::readdir(dir)) {
            const std::string name(ent->d_name);
            if (!isEligibleFilename(name)) {
                continue;
            }
            scheduleFileDebounce(name);
        }
        ::closedir(dir);
    }

    void onInotifyReadable() {
        if (stopping.load(std::memory_order_acquire) || inotify_fd < 0) {
            return;
        }
        alignas(struct inotify_event) char buf[8192];
        bool need_overflow_rescan = false;
        for (;;) {
            const ssize_t len = ::read(inotify_fd, buf, sizeof(buf));
            if (len > 0) {
                ssize_t offset = 0;
                while (offset < len) {
                    if (len - offset < static_cast<ssize_t>(sizeof(struct inotify_event))) {
                        break;
                    }
                    struct inotify_event ev{};
                    std::memcpy(&ev, buf + offset, sizeof(ev));
                    if ((ev.mask & IN_Q_OVERFLOW) != 0U) {
                        need_overflow_rescan = true;
                    } else if (ev.len > 0U && ((ev.mask & (IN_CLOSE_WRITE | IN_MOVED_TO)) != 0U)) {
                        const char* name_ptr = buf + offset + sizeof(struct inotify_event);
                        const std::size_t max_name =
                            std::min<std::size_t>(ev.len, static_cast<std::size_t>(len - offset) - sizeof(ev));
                        const std::size_t name_len = ::strnlen(name_ptr, max_name);
                        if (name_len > 0U) {
                            scheduleFileDebounce(std::string(name_ptr, name_len));
                        }
                    }
                    offset += static_cast<ssize_t>(sizeof(struct inotify_event)) + static_cast<ssize_t>(ev.len);
                }
                continue;
            }
            if (len < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        if (need_overflow_rescan) {
            overflow_rescan_count.fetch_add(1, std::memory_order_relaxed);
            rescanDirectory();
        }
    }

    void stopOnReactor() noexcept {
        stopping.store(true, std::memory_order_release);
        for (auto& [name, entry] : pending) {
            (void)name;
            if (entry.timer_id != 0) {
                reactor.cancelTimer(entry.timer_id);
                entry.timer_id = 0;
            }
        }
        pending.clear();
        updatePendingCount();
        if (reactor_watch_id != 0) {
            reactor.removeWatch(reactor_watch_id);
            reactor_watch_id = 0;
        }
        closeFdsNow();
        running.store(false, std::memory_order_release);
    }
};

DirectoryWatcher::DirectoryWatcher(
    net::NetReactor& reactor,
    DirectoryWatcherOptions options,
    IngestCallback on_file_ready)
    : impl_(std::make_shared<Impl>(reactor, std::move(options), std::move(on_file_ready))) {}

DirectoryWatcher::~DirectoryWatcher() {
    stop();
}

bool DirectoryWatcher::start(std::string* error) {
    std::lock_guard<std::mutex> lc_lock(impl_->lifecycle_mu);
    if (impl_->running.load(std::memory_order_acquire) &&
        !impl_->stopping.load(std::memory_order_acquire)) {
        return true;
    }
    if (!impl_->reactor.isRunning()) {
        if (error != nullptr) {
            *error = "NetReactor is not running";
        }
        return false;
    }
    if (impl_->options.watch_dir.empty()) {
        if (error != nullptr) {
            *error = "watch directory path is empty";
        }
        return false;
    }
    if (!core::ensureSecureDir(impl_->options.watch_dir, 0700U)) {
        if (error != nullptr) {
            *error = "failed to create/secure watch directory: " + impl_->options.watch_dir.string();
        }
        return false;
    }

    const int dfd = ::open(
        impl_->options.watch_dir.c_str(),
        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) {
        if (error != nullptr) {
            *error = "failed to open watch directory: " + std::string(std::strerror(errno));
        }
        return false;
    }

    const int ifd = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) {
        const std::string err = std::strerror(errno);
        ::close(dfd);
        if (error != nullptr) {
            *error = "inotify_init1 failed: " + err;
        }
        return false;
    }

    const uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_ONLYDIR;
    const int wd = ::inotify_add_watch(ifd, impl_->options.watch_dir.c_str(), mask);
    if (wd < 0) {
        const std::string err = std::strerror(errno);
        ::close(ifd);
        ::close(dfd);
        if (error != nullptr) {
            *error = "inotify_add_watch failed: " + err;
        }
        return false;
    }

    auto done = std::make_shared<std::promise<bool>>();
    auto fut = done->get_future();
    auto start_aborted = std::make_shared<std::atomic<bool>>(false);
    auto impl = impl_;
    impl->stopping.store(false, std::memory_order_release);

    impl->reactor.post([impl, dfd, ifd, wd, done, start_aborted]() {
        if (impl->stopping.load(std::memory_order_acquire) ||
            start_aborted->load(std::memory_order_acquire)) {
            ::close(ifd);
            ::close(dfd);
            done->set_value(false);
            return;
        }

        impl->dir_fd = dfd;
        impl->inotify_fd = ifd;
        impl->watch_wd = wd;
        std::weak_ptr<Impl> weak_self = impl;
        impl->reactor_watch_id = impl->reactor.addWatch(
            ifd,
            net::NetReactor::kEventRead,
            [weak_self](int /*fd*/, short revents) {
                if ((revents & net::NetReactor::kEventRead) != 0) {
                    if (auto self = weak_self.lock()) {
                        self->onInotifyReadable();
                    }
                }
            });

        if (impl->stopping.load(std::memory_order_acquire) ||
            start_aborted->load(std::memory_order_acquire)) {
            impl->stopOnReactor();
            done->set_value(false);
            return;
        }

        impl->running.store(true, std::memory_order_release);
        if (impl->options.scan_existing_on_start) {
            impl->rescanDirectory();
        }
        done->set_value(true);
    });

    if (fut.wait_for(std::chrono::seconds(2)) == std::future_status::ready) {
        return fut.get() && impl_->running.load(std::memory_order_acquire);
    }
    start_aborted->store(true, std::memory_order_release);
    impl->stopping.store(true, std::memory_order_release);
    impl->reactor.post([impl]() { impl->stopOnReactor(); });
    return false;
}

void DirectoryWatcher::stop() noexcept {
    if (!impl_) {
        return;
    }
    std::lock_guard<std::mutex> lc_lock(impl_->lifecycle_mu);
    impl_->stopping.store(true, std::memory_order_release);
    if (!impl_->reactor.isRunning() || impl_->reactor.isReactorThread()) {
        impl_->stopOnReactor();
        return;
    }
    auto done = std::make_shared<std::promise<void>>();
    auto fut = done->get_future();
    auto impl = impl_;
    impl->reactor.post([impl, done]() {
        impl->stopOnReactor();
        done->set_value();
    });
    (void)fut.wait_for(std::chrono::seconds(2));
}

bool DirectoryWatcher::isRunning() const noexcept {
    return impl_ && impl_->running.load(std::memory_order_acquire);
}

DirectoryWatcherStats DirectoryWatcher::stats() const {
    DirectoryWatcherStats s;
    if (!impl_) {
        return s;
    }
    s.ingested_count = impl_->ingested_count.load(std::memory_order_acquire);
    s.rejected_symlink_count = impl_->rejected_symlink_count.load(std::memory_order_acquire);
    s.rejected_other_count = impl_->rejected_other_count.load(std::memory_order_acquire);
    s.overflow_rescan_count = impl_->overflow_rescan_count.load(std::memory_order_acquire);
    s.pending_count = impl_->pending_count.load(std::memory_order_acquire);
    return s;
}

void DirectoryWatcher::triggerOverflowRescanForTest() {
    if (!impl_ || !impl_->running.load(std::memory_order_acquire) || !impl_->reactor.isRunning()) {
        return;
    }
    std::weak_ptr<Impl> weak_self = impl_;
    impl_->reactor.post([weak_self]() {
        if (auto self = weak_self.lock()) {
            if (!self->stopping.load(std::memory_order_acquire)) {
                self->overflow_rescan_count.fetch_add(1, std::memory_order_relaxed);
                self->rescanDirectory();
            }
        }
    });
}

} // namespace spamsheriff::cli
