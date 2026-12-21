#pragma once

#include "net/reactor.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>

namespace spamsheriff::cli {

struct DirectoryWatcherOptions {
    std::filesystem::path watch_dir;
    std::chrono::milliseconds debounce_ms{250};
    std::size_t max_file_bytes = 25U * 1024U * 1024U; // 25 MiB hard cap
    bool scan_existing_on_start = true;
    bool move_to_processed = true;
};

struct DirectoryWatcherStats {
    uint64_t ingested_count = 0;
    uint64_t rejected_symlink_count = 0;
    uint64_t rejected_other_count = 0;
    uint64_t overflow_rescan_count = 0;
    std::size_t pending_count = 0;
};

// Hardened Linux inotify DirectoryWatcher driven strictly on net::NetReactor:
//   - inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
//   - inotify_add_watch(dir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_ONLYDIR)
//   - Full directory rescan on IN_Q_OVERFLOW (and via triggerOverflowRescanForTest())
//   - Strict openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) + fstat S_ISREG + <= 25 MiB cap
//   - 250 ms file-size/mtime quiescence debounce timer on NetReactor
//   - Atomic collision-safe move into <watch_dir>/processed/ (never overwriting existing files)
class DirectoryWatcher final {
public:
    using IngestCallback = std::function<void(
        std::filesystem::path processed_path,
        std::string raw_bytes,
        std::string original_filename)>;

    DirectoryWatcher(
        net::NetReactor& reactor,
        DirectoryWatcherOptions options,
        IngestCallback on_file_ready);
    ~DirectoryWatcher();

    DirectoryWatcher(const DirectoryWatcher&) = delete;
    DirectoryWatcher& operator=(const DirectoryWatcher&) = delete;

    [[nodiscard]] bool start(std::string* error = nullptr);
    void stop() noexcept;

    [[nodiscard]] bool isRunning() const noexcept;
    [[nodiscard]] DirectoryWatcherStats stats() const;

    // Schedules the exact same full-directory rescan path used on IN_Q_OVERFLOW.
    void triggerOverflowRescanForTest();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace spamsheriff::cli
