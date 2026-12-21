#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>

namespace spamsheriff::core {

struct FileIdentity {
    uint64_t volume = 0;
    uint64_t file_id_high = 0;
    uint64_t file_id_low = 0;
    bool valid = false;
    bool operator==(const FileIdentity&) const = default;
};

class NativeFileLock {
public:
    NativeFileLock() = default;
    ~NativeFileLock();
    NativeFileLock(NativeFileLock&& other) noexcept;
    NativeFileLock& operator=(NativeFileLock&& other) noexcept;
    NativeFileLock(const NativeFileLock&) = delete;
    NativeFileLock& operator=(const NativeFileLock&) = delete;

    [[nodiscard]] bool acquire(const std::filesystem::path& path, bool blocking,
                               std::string* error = nullptr);
    void release() noexcept;
    [[nodiscard]] bool isLocked() const noexcept { return identity_.valid; }
    [[nodiscard]] FileIdentity lockedIdentity() const noexcept { return identity_; }
    [[nodiscard]] bool verifyPathIdentity(const std::filesystem::path& path,
                                          std::string* error = nullptr) const;

private:
#ifdef _WIN32
    void* handle_ = nullptr;
#else
    int handle_ = -1;
#endif
    FileIdentity identity_;
};

[[nodiscard]] bool readSecureFileBounded(const std::filesystem::path& path, std::size_t max_bytes,
                                         bool require_strict_perms, std::string* out_bytes,
                                         std::string* error = nullptr);

// Serialize writers with NativeFileLock when replacing a file or when readers
// must wait until directory sync and any rollback have completed.
[[nodiscard]] bool writeFileAtomicallySecure(const std::filesystem::path& path,
                                             std::span<const uint8_t> bytes, bool overwrite_existing,
                                             std::string* error = nullptr);
[[nodiscard]] bool repairSecureFilePermissions(const std::filesystem::path& path, unsigned int mode,
                                               std::string* error = nullptr);
[[nodiscard]] bool verifySecureFilePermissions(const std::filesystem::path& path,
                                               std::string* error = nullptr);
// Pass the file path, including its filename.
[[nodiscard]] bool syncParentDirectory(const std::filesystem::path& path, std::string* error = nullptr);

namespace detail {

// Runs after publication, before the writer releases its lock. Returning false
// exercises the same rollback path as a failed directory sync.
using PublicationSyncFn = bool (*)(const std::filesystem::path& path);
class ScopedPublicationSyncHook {
public:
    explicit ScopedPublicationSyncHook(PublicationSyncFn hook) noexcept;
    ~ScopedPublicationSyncHook();

    ScopedPublicationSyncHook(const ScopedPublicationSyncHook&) = delete;
    ScopedPublicationSyncHook& operator=(const ScopedPublicationSyncHook&) = delete;

private:
    PublicationSyncFn previous_;
};

#ifdef _WIN32
bool ensureSecureWindowsDirectory(const std::filesystem::path& path);
#else
using OpenDirFn = int (*)(const char* path, int flags);
using FsyncDirFn = int (*)(int fd);

// Inject failures into the individual POSIX directory operations.
class ScopedDirSyncHooks {
public:
    ScopedDirSyncHooks(OpenDirFn open_fn, FsyncDirFn fsync_fn) noexcept;
    ~ScopedDirSyncHooks();

    ScopedDirSyncHooks(const ScopedDirSyncHooks&) = delete;
    ScopedDirSyncHooks& operator=(const ScopedDirSyncHooks&) = delete;

private:
    OpenDirFn prev_open_ = nullptr;
    FsyncDirFn prev_fsync_ = nullptr;
};
#endif

} // namespace detail
} // namespace spamsheriff::core
