#include "cli/dir_watcher.h"

#include "core/paths.h"
#include "core/sanitize.h"

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <optional>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <cstdio>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/inotify.h>
#endif
#endif

namespace spamsheriff::cli {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
namespace fs = std::filesystem;
constexpr std::size_t maxBytes = 25U * 1024U * 1024U;

bool isEligibleFilename(std::string_view name) {
    if (name.empty() || name.front() == '.' || name.find('/') != name.npos ||
        name.find('\0') != name.npos) {
        return false;
    }
#ifdef _WIN32
    if (name.find_first_of("\\:") != name.npos) {
        return false;
    }
#endif
    const auto lower = core::toLowerAscii(name);
    return lower.ends_with(".eml") || lower.ends_with(".mbox");
}

#ifdef _WIN32
using Handle = HANDLE;
const Handle invalid = INVALID_HANDLE_VALUE;
#else
using Handle = int;
constexpr Handle invalid = -1;
#endif

struct File {
    Handle value = invalid;
    explicit File(Handle h = invalid) : value(h) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() { close(); }
    void close() {
        if (value != invalid) {
#ifdef _WIN32
            ::CloseHandle(value);
#else
            ::close(value);
#endif
            value = invalid;
        }
    }
};

enum class Kind { Regular, Link, Other };

struct Stamp {
    Kind kind = Kind::Other;
    uint64_t volume = 0;
    uint64_t id = 0;
    uint64_t size = 0;
    int64_t mtime = 0;
    long nanos = 0;
    bool operator==(const Stamp&) const = default;
};

#ifdef _WIN32
// Pin the directory while using path-based APIs. Deny deletion/rename and
// inspect the directory itself, including any junction or other reparse point.
HANDLE openDirectory(const fs::path& path) {
    const auto h = ::CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING,
                                 FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h != invalid) {
        BY_HANDLE_FILE_INFORMATION info{};
        if (::GetFileInformationByHandle(h, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
            !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            return h;
        }
        ::CloseHandle(h);
    }
    return invalid;
}

HANDLE openFile(const fs::path& path, bool reading) {
    return ::CreateFileW(path.c_str(), reading ? GENERIC_READ : FILE_READ_ATTRIBUTES,
                         FILE_SHARE_READ | FILE_SHARE_DELETE | (reading ? 0U : FILE_SHARE_WRITE),
                         nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                         nullptr);
}

std::optional<Stamp> inspect(Handle h) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (h == invalid || ::GetFileType(h) != FILE_TYPE_DISK || !::GetFileInformationByHandle(h, &info)) {
        return std::nullopt;
    }
    const auto combine = [](DWORD hi, DWORD lo) { return (static_cast<uint64_t>(hi) << 32U) | lo; };
    const auto flags = info.dwFileAttributes;
    const auto kind = (flags & FILE_ATTRIBUTE_REPARSE_POINT) ? Kind::Link :
                      (flags & FILE_ATTRIBUTE_DIRECTORY) ? Kind::Other : Kind::Regular;
    return Stamp{kind, info.dwVolumeSerialNumber, combine(info.nFileIndexHigh, info.nFileIndexLow),
                 combine(info.nFileSizeHigh, info.nFileSizeLow),
                 static_cast<int64_t>(combine(info.ftLastWriteTime.dwHighDateTime,
                                              info.ftLastWriteTime.dwLowDateTime)), 0};
}
#else
Stamp stampOf(const struct stat& st) {
#ifdef __APPLE__
    const auto modified = st.st_mtimespec;
#else
    const auto modified = st.st_mtim;
#endif
    const auto kind = S_ISLNK(st.st_mode) ? Kind::Link : S_ISREG(st.st_mode) ? Kind::Regular : Kind::Other;
    return Stamp{kind, static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino),
                 static_cast<uint64_t>(st.st_size), modified.tv_sec, modified.tv_nsec};
}

std::optional<Stamp> inspect(Handle h) {
    struct stat st{};
    if (::fstat(h, &st) != 0) {
        return std::nullopt;
    }
    return stampOf(st);
}

std::optional<Stamp> inspectAt(int dir, const std::string& name) {
    struct stat st{};
    if (::fstatat(dir, name.c_str(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return std::nullopt;
    }
    return stampOf(st);
}
#endif

bool readBytes(Handle h, std::string& bytes) {
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto count = std::min<std::size_t>(bytes.size() - offset, 65536U);
#ifdef _WIN32
        DWORD n = 0;
        if (!::ReadFile(h, bytes.data() + offset, static_cast<DWORD>(count), &n, nullptr) || !n) {
            return false;
        }
#else
        const auto n = ::read(h, bytes.data() + offset, count);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return false;
        }
#endif
        offset += static_cast<std::size_t>(n);
    }
    return true;
}

struct Counters {
    std::atomic<uint64_t> ingested{0};
    std::atomic<uint64_t> links{0};
    std::atomic<uint64_t> other{0};
    std::atomic<uint64_t> overflows{0};
};

// One independent session per start. A stopped session cannot rearm a timer
// or deliver a stale file to the next session.
struct Session : std::enable_shared_from_this<Session> {
    net::NetReactor& reactor;
    const DirectoryWatcherOptions options;
    const DirectoryWatcher::IngestCallback callback;
    const std::shared_ptr<Counters> counts;
    File directory;
#ifdef __linux__
    std::shared_ptr<File> inotify_fd;
    net::NetReactor::WatchId watch = 0;
    std::unordered_set<std::string> changed;
#else
    std::unordered_map<std::string, Stamp> observed;
#endif
    net::NetReactor::TimerId timer = 0;
    std::mutex mutex;
    std::condition_variable wake;
    std::atomic<bool> stopped{false};
    bool requested = false;
    bool rescan = false;
    bool finished = false;
    bool delivery_pending = false;
    bool in_callback = false;
    std::atomic<std::size_t> pending_count{0};

    struct Pending {
        Stamp stamp;
        Clock::time_point due;
    };
    std::unordered_map<std::string, Pending> pending;

    Session(net::NetReactor& r, DirectoryWatcherOptions opts, DirectoryWatcher::IngestCallback cb,
            std::shared_ptr<Counters> metrics)
        : reactor(r), options(std::move(opts)), callback(std::move(cb)), counts(std::move(metrics)) {}

    std::optional<Stamp> metadata(const std::string& name) const {
#ifdef _WIN32
        File file(openFile(options.watch_dir / core::utf8ToPath(name), false));
        return inspect(file.value);
#else
        return inspectAt(directory.value, name);
#endif
    }

    void observe(const std::string& name, const std::optional<Stamp>& stamp) {
        if (!stamp || stamp->kind != Kind::Regular || stamp->size > options.max_file_bytes) {
            pending.erase(name);
            if (stamp && stamp->kind == Kind::Link) {
                ++counts->links;
            } else if (stamp) {
                ++counts->other;
            }
        } else {
            pending[name] = {*stamp, Clock::now() + options.debounce_ms};
        }
    }

    void scan(bool force, bool baseline = false) {
#ifndef __linux__
        std::unordered_map<std::string, Stamp> current;
#else
        (void)force;
        (void)baseline;
#endif
        const auto visit = [&](const std::string& name) {
            if (!isEligibleFilename(name)) {
                return;
            }
            const auto stamp = metadata(name);
#ifndef __linux__
            if (stamp) {
                current.emplace(name, *stamp);
                const auto prior = observed.find(name);
                if (baseline || (!force && prior != observed.end() && prior->second == *stamp)) {
                    return;
                }
            }
#endif
            observe(name, stamp);
        };
#ifdef _WIN32
        std::error_code ec;
        for (fs::directory_iterator it(options.watch_dir, ec), end; !ec && it != end && !stopped;
             it.increment(ec)) {
            try {
                visit(core::pathToUtf8(it->path().filename()));
            } catch (const std::system_error&) {
                ++counts->other; // Unrepresentable filename.
            }
        }
        if (ec) {
            return;
        }
#else
        const int fd = ::openat(directory.value, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            return;
        }
        DIR* dir = ::fdopendir(fd);
        if (!dir) {
            ::close(fd);
            return;
        }
        while (!stopped) {
            const auto* entry = ::readdir(dir);
            if (!entry) {
                break;
            }
            visit(entry->d_name);
        }
        ::closedir(dir);
#endif
#ifndef __linux__
        observed.swap(current);
#endif
    }

    std::optional<fs::path> moveToProcessed(const std::string& name, const Stamp& expected) {
        const auto destination = options.watch_dir / "processed";
#ifdef _WIN32
        if (!::CreateDirectoryW(destination.c_str(), nullptr) && ::GetLastError() != ERROR_ALREADY_EXISTS) {
            return std::nullopt;
        }
        File processed(openDirectory(destination));
        const auto source = options.watch_dir / core::utf8ToPath(name);
#else
        if (::mkdirat(directory.value, "processed", 0700) != 0 && errno != EEXIST) {
            return std::nullopt;
        }
        File processed(::openat(directory.value, "processed", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
#endif
        if (processed.value == invalid) {
            return std::nullopt;
        }

        const auto dot = name.rfind('.');
        for (uint32_t suffix = 0; suffix < 100000U && !stopped; ++suffix) {
            auto candidate = name;
            if (suffix) {
                candidate.insert(dot, "-" + std::to_string(suffix));
            }
            const auto path = destination / core::utf8ToPath(candidate);
            if (metadata(name) != expected || stopped) {
                return std::nullopt;
            }
            // Use a single no-replace operation. Never fall back to a
            // check-then-rename sequence or unlink a possibly replaced source.
#ifdef _WIN32
            if (::MoveFileExW(source.c_str(), path.c_str(), 0)) {
                File moved(openFile(path, false));
                if (inspect(moved.value) == expected) {
                    return path;
                }
                return std::nullopt;
            }
            const auto error = ::GetLastError();
            if (error == ERROR_SHARING_VIOLATION) {
                if (::GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES) {
                    continue;
                }
                // A reader may temporarily deny delete access without changing the stamp.
                observe(name, expected);
                return std::nullopt;
            }
            if (error != ERROR_ALREADY_EXISTS && error != ERROR_FILE_EXISTS &&
                !(error == ERROR_ACCESS_DENIED && ::GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES)) {
                break;
            }
#else
#ifdef __APPLE__
            const int rc = ::renameatx_np(directory.value, name.c_str(), processed.value,
                                          candidate.c_str(), RENAME_EXCL);
#else
            const int rc = ::renameat2(directory.value, name.c_str(), processed.value,
                                       candidate.c_str(), RENAME_NOREPLACE);
#endif
            if (rc == 0) {
                if (inspectAt(processed.value, candidate) == expected) {
                    return path;
                }
                return std::nullopt;
            }
            if (errno != EEXIST) {
                break;
            }
#endif
        }
        return std::nullopt;
    }

    void ingest(const std::string& name, const Stamp& expected) {
        const auto path = options.watch_dir / core::utf8ToPath(name);
#ifdef _WIN32
        File file(openFile(path, true));
        if (file.value == invalid && ::GetLastError() == ERROR_SHARING_VIOLATION) {
            observe(name, metadata(name));
            return;
        }
#else
        int fd;
        do {
            fd = ::openat(directory.value, name.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        } while (fd < 0 && errno == EINTR);
        File file(fd);
#endif
        const auto opened = file.value == invalid ? std::nullopt : inspect(file.value);
        if (opened != expected) {
            const auto current = metadata(name);
            if (opened || current != expected) {
                observe(name, current);
            } else {
                ++counts->other;
            }
            return;
        }

        std::string bytes(static_cast<std::size_t>(expected.size), '\0');
        const bool ok = readBytes(file.value, bytes);
        const auto current = metadata(name);
        if (current != expected || inspect(file.value) != expected) {
            observe(name, current);
            return;
        }
        if (stopped) {
            return;
        }
        if (!ok) {
            ++counts->other;
            return;
        }
        auto final_path = options.move_to_processed ? moveToProcessed(name, expected) : std::optional(path);
        file.close();
        if (!final_path) {
            if (!stopped && !pending.contains(name)) {
                const auto latest = metadata(name);
                if (latest != expected) {
                    // The source changed or disappeared during the move.
                    observe(name, latest);
                } else {
                    ++counts->other;
                }
            }
            return;
        }

        // At most one bounded payload may be waiting for the reactor.
        std::unique_lock lock(mutex);
        if (stopped) {
            return;
        }
        delivery_pending = true;
        reactor.post([weak = weak_from_this(), path = std::move(*final_path), bytes = std::move(bytes),
                      name]() mutable {
            auto self = weak.lock();
            if (!self) {
                return;
            }
            {
                std::lock_guard guard(self->mutex);
                if (self->stopped) {
                    return;
                }
                self->in_callback = true;
            }
            struct DeliveryGuard {
                Session& session;
                ~DeliveryGuard() {
                    std::lock_guard guard(session.mutex);
                    session.in_callback = false;
                    session.delivery_pending = false;
                    session.wake.notify_all();
                }
            } delivery{*self};
            ++self->counts->ingested;
            try {
                if (self->callback) {
                    self->callback(std::move(path), std::move(bytes), name);
                }
            } catch (...) {
                // The file was already delivered. Keep the reactor alive for subsequent files.
            }
        });
        wake.wait(lock, [&] { return stopped || !delivery_pending; });
    }

    void requestScan() {
        std::lock_guard lock(mutex);
        if (!stopped) {
            ++counts->overflows;
            requested = rescan = true;
            wake.notify_all();
        }
    }

#ifdef __linux__
    void onReadable(int fd) {
        std::lock_guard lock(mutex);
        if (stopped) {
            return;
        }
        // Limit work per readiness notification. The watch is level-triggered.
        char buf[8192];
        const auto n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) {
            return;
        }
        const auto size = static_cast<std::size_t>(n);
        for (std::size_t pos = 0; size - pos >= sizeof(inotify_event);) {
            inotify_event event{};
            std::memcpy(&event, buf + pos, sizeof(event));
            pos += sizeof(event);
            if (event.len > size - pos) {
                break;
            }
            if (event.mask & IN_Q_OVERFLOW) {
                ++counts->overflows;
                rescan = true;
            } else if (event.len && (event.mask & (IN_CLOSE_WRITE | IN_MOVED_TO))) {
                std::string name(buf + pos, ::strnlen(buf + pos, event.len));
                if (isEligibleFilename(name)) {
                    changed.insert(std::move(name));
                }
            }
            pos += event.len;
        }
        requested = true;
        wake.notify_all();
    }
#endif

    void armTimer() {
#ifdef __linux__
        if (pending.empty()) {
            return;
        }
        auto due = Clock::time_point::max();
#else
        auto due = Clock::now() + 100ms;
#endif
        for (const auto& entry : pending) {
            due = std::min(due, entry.second.due);
        }
        std::lock_guard lock(mutex);
        if (timer || stopped) {
            return;
        }
        timer = reactor.callAfter(std::chrono::ceil<std::chrono::milliseconds>(due - Clock::now()),
            [weak = weak_from_this()] {
                if (auto self = weak.lock()) {
                    std::lock_guard guard(self->mutex);
                    self->timer = 0;
                    self->requested = true;
                    self->wake.notify_all();
                }
            });
    }

    void run() {
        std::unique_lock lock(mutex);
        while (!stopped) {
            wake.wait(lock, [&] { return requested || stopped; });
            if (stopped) {
                break;
            }
            requested = false;
            const bool force = std::exchange(rescan, false);
#ifdef __linux__
            auto names = std::move(changed);
            changed.clear();
            lock.unlock();
            if (force) {
                scan(true);
            } else {
                for (const auto& name : names) {
                    if (stopped) {
                        break;
                    }
                    observe(name, metadata(name));
                }
            }
#else
            lock.unlock();
            scan(force);
#endif
            const auto now = Clock::now();
            std::vector<std::pair<std::string, Stamp>> ready;
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->second.due <= now) {
                    ready.emplace_back(it->first, it->second.stamp);
                    it = pending.erase(it);
                } else {
                    ++it;
                }
            }
            pending_count = pending.size() + ready.size();
            for (const auto& [name, stamp] : ready) {
                if (stopped) {
                    break;
                }
                ingest(name, stamp);
                --pending_count;
            }
            pending_count = pending.size();
            armTimer();
            lock.lock();
        }
        lock.unlock();
        directory.close();
        lock.lock();
        finished = true;
        wake.notify_all();
    }

    bool start(std::string* error) {
        const auto fail = [error](const char* message) {
            if (error) {
                *error = message;
            }
            return false;
        };
        if (!reactor.isRunning()) {
            return fail("NetReactor is not running");
        }
        if (!core::ensureSecureDir(options.watch_dir, 0700U)) {
            return fail("failed to create/secure watch directory");
        }
#ifdef _WIN32
        directory.value = openDirectory(options.watch_dir);
#else
        directory.value = ::open(options.watch_dir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
#endif
        if (directory.value == invalid) {
            return fail("failed to open watch directory");
        }
#ifdef __linux__
        inotify_fd = std::make_shared<File>();
        inotify_fd->value = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        constexpr uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_ONLYDIR | IN_DONT_FOLLOW;
        if (inotify_fd->value < 0 ||
            ::inotify_add_watch(inotify_fd->value, options.watch_dir.c_str(), mask) < 0) {
            return fail("failed to register inotify watch");
        }
        // The watch itself also pins the descriptor if shutdown drops the removal posts.
        watch = reactor.addWatch(inotify_fd->value, net::NetReactor::kEventRead,
            [weak = weak_from_this(), fd = inotify_fd](int, short) {
                if (auto self = weak.lock()) {
                    self->onReadable(fd->value);
                }
            });
#else
        // Capture the baseline before start returns, so subsequent arrivals
        // cannot be mistaken for pre-existing files on the first poll.
        if (!options.scan_existing_on_start) {
            scan(false, true);
        }
#endif
        {
            std::lock_guard lock(mutex);
            requested = true;
            rescan = rescan || options.scan_existing_on_start;
        }
        try {
            std::thread([self = shared_from_this()] { self->run(); }).detach();
        } catch (const std::system_error&) {
            requestStop();
            return fail("failed to start directory watcher worker");
        }
        return true;
    }

    void requestStop() {
        std::lock_guard lock(mutex);
        stopped = true;
        if (timer) {
            reactor.cancelTimer(timer);
        }
#ifdef __linux__
        reactor.removeWatch(watch);
        // removeWatch is deferred, even when called from the reactor itself.
        reactor.post([fd = std::move(inotify_fd)] {});
#endif
        wake.notify_all();
    }

    bool hasStopped() {
        std::lock_guard lock(mutex);
        return finished && !in_callback;
    }

    void waitForStop() {
        std::unique_lock lock(mutex);
        wake.wait(lock, [&] { return finished && !in_callback; });
    }
};

} // namespace

struct DirectoryWatcher::Impl {
    net::NetReactor& reactor;
    DirectoryWatcherOptions options;
    IngestCallback callback;
    std::shared_ptr<Counters> counts = std::make_shared<Counters>();
    std::mutex mutex;
    std::shared_ptr<Session> session;
    std::vector<std::shared_ptr<Session>> retiring;

    void pruneRetiring() {
        std::erase_if(retiring, [](const auto& prior) { return prior->hasStopped(); });
    }

    Impl(net::NetReactor& r, DirectoryWatcherOptions opts, IngestCallback cb)
        : reactor(r), options(std::move(opts)), callback(std::move(cb)) {
        options.max_file_bytes = std::min(options.max_file_bytes, maxBytes);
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
    std::lock_guard lock(impl_->mutex);
    impl_->pruneRetiring();
    if (impl_->session) {
        return true;
    }
    auto session = std::make_shared<Session>(impl_->reactor, impl_->options, impl_->callback, impl_->counts);
    if (!session->start(error)) {
        return false;
    }
    impl_->session = std::move(session);
    return true;
}

void DirectoryWatcher::stop() noexcept {
    auto impl = impl_;
    std::vector<std::shared_ptr<Session>> waiting;
    {
        std::lock_guard lock(impl->mutex);
        impl->pruneRetiring();
        if (impl->session) {
            impl->session->requestStop();
            impl->retiring.push_back(std::move(impl->session));
        }
        if (impl->reactor.isReactorThread()) {
            return;
        }
        // Leave sessions visible to concurrent callers while callbacks unwind.
        waiting = impl->retiring;
    }
    for (const auto& prior : waiting) {
        prior->waitForStop();
    }
    std::lock_guard lock(impl->mutex);
    impl->pruneRetiring();
}

bool DirectoryWatcher::isRunning() const noexcept {
    std::lock_guard lock(impl_->mutex);
    return impl_->session && impl_->reactor.isRunning();
}

DirectoryWatcherStats DirectoryWatcher::stats() const {
    std::lock_guard lock(impl_->mutex);
    const auto& counts = *impl_->counts;
    return {counts.ingested.load(), counts.links.load(), counts.other.load(), counts.overflows.load(),
            impl_->session ? impl_->session->pending_count.load() : 0U};
}

void DirectoryWatcher::triggerOverflowRescanForTest() {
    std::lock_guard lock(impl_->mutex);
    if (impl_->session) {
        impl_->session->requestScan();
    }
}

} // namespace spamsheriff::cli
