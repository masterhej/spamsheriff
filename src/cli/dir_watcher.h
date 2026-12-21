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

// inotify on Linux and timer-driven polling on macOS and Windows.
// A worker verifies stable regular files without following links and moves
// them without overwriting existing files. Callbacks run on NetReactor.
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
