#include "core/platform_file.h"

#include <openssl/crypto.h>
#include <openssl/rand.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spamsheriff::core {
namespace fs = std::filesystem;

namespace detail {

std::atomic<PublicationSyncFn> g_publication_sync_hook{nullptr};

ScopedPublicationSyncHook::ScopedPublicationSyncHook(PublicationSyncFn hook) noexcept
    : previous_(g_publication_sync_hook.exchange(hook)) {}

ScopedPublicationSyncHook::~ScopedPublicationSyncHook() {
    g_publication_sync_hook.store(previous_);
}

#ifndef _WIN32
std::atomic<OpenDirFn> g_open_dir_hook{nullptr};
std::atomic<FsyncDirFn> g_fsync_dir_hook{nullptr};

ScopedDirSyncHooks::ScopedDirSyncHooks(OpenDirFn open_fn, FsyncDirFn fsync_fn) noexcept
    : prev_open_(g_open_dir_hook.exchange(open_fn, std::memory_order_acq_rel)),
      prev_fsync_(g_fsync_dir_hook.exchange(fsync_fn, std::memory_order_acq_rel)) {}

ScopedDirSyncHooks::~ScopedDirSyncHooks() {
    g_open_dir_hook.store(prev_open_, std::memory_order_release);
    g_fsync_dir_hook.store(prev_fsync_, std::memory_order_release);
}
#endif

} // namespace detail

namespace {

bool fileError(std::string* error, const char* message) {
    if (error) {
        *error = message;
    }
    return false;
}

bool systemError(std::string* error, const char* operation) {
#ifdef _WIN32
    const int code = static_cast<int>(::GetLastError());
#else
    const int code = errno;
#endif
    if (error) {
        *error = std::string(operation) + ": " + std::system_category().message(code);
    }
    return false;
}

bool validPath(const fs::path& path) {
    return !path.empty() && path.native().find(fs::path::value_type{}) == fs::path::string_type::npos;
}

#ifdef _WIN32
using Handle = HANDLE;
const Handle invalidHandle = INVALID_HANDLE_VALUE;
constexpr DWORD shareMode = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

bool closeFile(Handle handle) {
    return ::CloseHandle(handle) != 0;
}
#else
using Handle = int;
constexpr Handle invalidHandle = -1;

bool closeFile(Handle fd) {
    return ::close(fd) == 0;
}
#endif

struct File {
    Handle handle = invalidHandle;
    explicit File(Handle h) : handle(h) {}
    File(const File&) = delete;
    File& operator=(const File&) = delete;
    ~File() {
        if (handle != invalidHandle) {
            closeFile(handle);
        }
    }
    Handle detach() { return std::exchange(handle, invalidHandle); }
};

#ifdef _WIN32
// Keep both SIDs, the ACL and the descriptor alive for the entire creation call.
class OwnerAccess {
public:
    bool init(bool directory = false) {
        HANDLE token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return false;
        }
        File guard(token);
        DWORD size = 0;
        if (!::GetTokenInformation(token, TokenUser, user_, sizeof(user_), &size) ||
            !::GetTokenInformation(token, TokenOwner, owner_, sizeof(owner_), &size)) {
            return false;
        }
        const DWORD inheritance = directory ? OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE : 0;
        return ::InitializeAcl(acl(), sizeof(acl_), ACL_REVISION) &&
               ::AddAccessAllowedAceEx(acl(), ACL_REVISION, inheritance, FILE_ALL_ACCESS, sid()) &&
               ::InitializeSecurityDescriptor(&descriptor_, SECURITY_DESCRIPTOR_REVISION) &&
               ::SetSecurityDescriptorOwner(&descriptor_, sid(), FALSE) &&
               ::SetSecurityDescriptorDacl(&descriptor_, TRUE, acl(), FALSE) &&
               ::SetSecurityDescriptorControl(&descriptor_, SE_DACL_PROTECTED, SE_DACL_PROTECTED);
    }

    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), &descriptor_, FALSE};

    bool check(Handle handle, bool repair) {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (::GetSecurityInfo(handle, SE_FILE_OBJECT,
                              OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr,
                              &dacl, nullptr, &sd) != ERROR_SUCCESS) {
            return false;
        }
        // An elevated token can default to the Administrators group as owner.
        // The protected DACL must still grant access only to the user.
        const auto defaultOwner = reinterpret_cast<TOKEN_OWNER*>(owner_)->Owner;
        const bool owned =
            owner && (::EqualSid(owner, sid()) || (defaultOwner && ::EqualSid(owner, defaultOwner)));
        SECURITY_DESCRIPTOR_CONTROL flags{};
        DWORD revision = 0;
        void* raw = nullptr;
        bool ok = owned && dacl && dacl->AceCount == 1 &&
                  ::GetSecurityDescriptorControl(sd, &flags, &revision) &&
                  (flags & SE_DACL_PROTECTED) && ::GetAce(dacl, 0, &raw);
        if (ok) {
            auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
            ok = ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                 !(ace->Header.AceFlags & INHERIT_ONLY_ACE) && ::EqualSid(&ace->SidStart, sid()) &&
                 (ace->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
        }
        ::LocalFree(sd);
        if (repair && owned) {
            return ::SetSecurityInfo(handle, SE_FILE_OBJECT,
                                     DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                     nullptr, nullptr, acl(), nullptr) == ERROR_SUCCESS;
        }
        return ok;
    }

private:
    PSID sid() { return reinterpret_cast<TOKEN_USER*>(user_)->User.Sid; }
    PACL acl() { return reinterpret_cast<PACL>(acl_); }
    alignas(TOKEN_USER) BYTE user_[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
    alignas(TOKEN_OWNER) BYTE owner_[sizeof(TOKEN_OWNER) + SECURITY_MAX_SID_SIZE]{};
    alignas(ACL) BYTE acl_[sizeof(ACL) + sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE]{};
    SECURITY_DESCRIPTOR descriptor_{};
};

bool regularHandle(Handle handle, bool directory = false) {
    FILE_ATTRIBUTE_TAG_INFO info{};
    return ::GetFileType(handle) == FILE_TYPE_DISK &&
           ::GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info)) &&
           !(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
           ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == directory;
}

FileIdentity identityOf(Handle handle) {
    FILE_ID_INFO info{};
    if (!regularHandle(handle) ||
        !::GetFileInformationByHandleEx(handle, FileIdInfo, &info, sizeof(info))) {
        return {};
    }
    FileIdentity id{info.VolumeSerialNumber, 0, 0, true};
    std::memcpy(&id.file_id_low, info.FileId.Identifier, 8);
    std::memcpy(&id.file_id_high, info.FileId.Identifier + 8, 8);
    return id;
}

Handle openFile(const fs::path& path, bool repair, bool read) {
    const DWORD access =
        FILE_READ_ATTRIBUTES | READ_CONTROL | (read ? GENERIC_READ : 0) | (repair ? WRITE_DAC : 0);
    return ::CreateFileW(path.c_str(), access, shareMode, nullptr, OPEN_EXISTING,
                         FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
}

FileIdentity pathIdentity(const fs::path& path) {
    File file(openFile(path, false, false));
    return identityOf(file.handle);
}

bool checkFile(Handle handle, bool strict, bool repair, unsigned int, std::string* error) {
    if (handle == invalidHandle) {
        return systemError(error, "Open file");
    }
    if (!regularHandle(handle)) {
        return fileError(error, "Expected a regular file without a reparse point");
    }
    OwnerAccess owner;
    return (!strict && !repair) || (owner.init() && owner.check(handle, repair)) ||
           fileError(error, "Expected a protected owner-only file DACL");
}
#else
FileIdentity identityOf(const struct stat& st) {
    if (!S_ISREG(st.st_mode)) {
        return {};
    }
    return {static_cast<uint64_t>(st.st_dev), 0, static_cast<uint64_t>(st.st_ino), true};
}

FileIdentity pathIdentity(const fs::path& path) {
    struct stat st{};
    return ::lstat(path.c_str(), &st) == 0 ? identityOf(st) : FileIdentity{};
}

Handle openFile(const fs::path& path, bool, bool) {
    // Opening a FIFO must not block before we can check its type.
    return ::open(path.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
}

bool checkFile(Handle fd, bool strict, bool repair, unsigned int mode, std::string* error) {
    struct stat st{};
    if (fd < 0 || ::fstat(fd, &st) != 0) {
        return systemError(error, "Open or inspect file");
    }
    if (!S_ISREG(st.st_mode)) {
        return fileError(error, "Expected a regular file");
    }
    if ((strict || repair) && st.st_uid != ::geteuid()) {
        return fileError(error, "Unexpected file owner");
    }
    if (repair) {
        return ::fchmod(fd, static_cast<mode_t>(mode)) == 0 || systemError(error, "Set file mode");
    }
    return !strict || (st.st_mode & 07777) == 0600 ||
           fileError(error, "Expected strict 0600 file permissions");
}

bool flushFile(int fd, int (*sync)(int) = nullptr) {
    int rc;
    do {
        if (sync) {
            errno = 0;
        }
        rc = sync ? sync(fd) : ::fsync(fd);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0 && errno == 0) {
        errno = EIO;
    }
    return rc == 0;
}

bool syncDirectory(const fs::path& dir, std::string* error) {
    const auto openDir = detail::g_open_dir_hook.load();
    const auto syncDir = detail::g_fsync_dir_hook.load();
    constexpr int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    File fd(openDir ? openDir(dir.c_str(), flags) : ::open(dir.c_str(), flags));
    if (fd.handle < 0 || !flushFile(fd.handle, syncDir)) {
        return systemError(error, "Sync parent directory");
    }
    return closeFile(fd.detach()) || systemError(error, "Close parent directory");
}
#endif

} // namespace

#ifdef _WIN32
bool detail::ensureSecureWindowsDirectory(const fs::path& path) {
    const auto parent = path.parent_path();
    if (path == parent) {
        return false;
    }
    std::error_code ec;
    if (!parent.empty() && !fs::exists(parent, ec) && (ec || !ensureSecureWindowsDirectory(parent))) {
        return false;
    }
    OwnerAccess owner;
    if (!owner.init(true) || (!::CreateDirectoryW(path.c_str(), &owner.attributes) &&
                              ::GetLastError() != ERROR_ALREADY_EXISTS)) {
        return false;
    }
    File file(::CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES, shareMode,
                            nullptr, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    return file.handle != invalidHandle && regularHandle(file.handle, true) &&
           owner.check(file.handle, true);
}
#endif

NativeFileLock::~NativeFileLock() {
    release();
}

NativeFileLock::NativeFileLock(NativeFileLock&& other) noexcept {
    *this = std::move(other);
}

NativeFileLock& NativeFileLock::operator=(NativeFileLock&& other) noexcept {
    if (this != &other) {
        release();
        std::swap(handle_, other.handle_);
        identity_ = std::exchange(other.identity_, {});
    }
    return *this;
}

bool NativeFileLock::acquire(const fs::path& path, bool blocking, std::string* error) {
    if (isLocked()) {
        return verifyPathIdentity(path, error);
    }
    if (!validPath(path)) {
        return fileError(error, "Invalid lock path");
    }
#ifdef _WIN32
    OwnerAccess owner;
    if (!owner.init()) {
        return systemError(error, "Create owner DACL");
    }
    File file(::CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | WRITE_DAC, shareMode,
                            &owner.attributes, OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (!checkFile(file.handle, true, true, 0600, error)) {
        return false;
    }
    OVERLAPPED offset{};
    const DWORD flags = LOCKFILE_EXCLUSIVE_LOCK | (blocking ? 0 : LOCKFILE_FAIL_IMMEDIATELY);
    if (!::LockFileEx(file.handle, flags, 0, MAXDWORD, MAXDWORD, &offset)) {
        return systemError(error, "Lock file");
    }
    identity_ = identityOf(file.handle);
#else
    File file(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600));
    if (!checkFile(file.handle, true, true, 0600, error)) {
        return false;
    }
    int rc;
    do {
        rc = ::flock(file.handle, LOCK_EX | (blocking ? 0 : LOCK_NB));
    } while (rc != 0 && errno == EINTR);
    struct stat st{};
    if (rc != 0 || ::fstat(file.handle, &st) != 0) {
        return systemError(error, "Lock or inspect file");
    }
    identity_ = identityOf(st);
#endif
    if (!identity_.valid || identity_ != pathIdentity(path)) {
        identity_ = {};
        return fileError(error, "Lock file identity changed during acquisition");
    }
    handle_ = file.detach();
    return true;
}

bool NativeFileLock::verifyPathIdentity(const fs::path& path, std::string* error) const {
    return (isLocked() && validPath(path) && identity_ == pathIdentity(path)) ||
           fileError(error, "Path does not identify the locked file");
}

void NativeFileLock::release() noexcept {
    if (!isLocked()) {
        return;
    }
    identity_ = {};
#ifdef _WIN32
    OVERLAPPED offset{};
    ::UnlockFileEx(handle_, 0, MAXDWORD, MAXDWORD, &offset);
    closeFile(std::exchange(handle_, nullptr));
#else
    (void)::flock(handle_, LOCK_UN);
    closeFile(std::exchange(handle_, -1));
#endif
}

bool repairSecureFilePermissions(const fs::path& path, unsigned int mode, std::string* error) {
    if (!validPath(path)) {
        return fileError(error, "Invalid file path");
    }
#ifndef _WIN32
    // Closing another descriptor for an open SQLite database or SHM file
    // would release the process's POSIX record locks on that file.
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        return systemError(error, "Inspect file");
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != ::geteuid()) {
        return fileError(error, "Expected a regular file owned by this user");
    }
    return (st.st_mode & 07777U) == mode ||
           ::fchmodat(AT_FDCWD, path.c_str(), static_cast<mode_t>(mode), AT_SYMLINK_NOFOLLOW) == 0 ||
           systemError(error, "Set file mode");
#else
    File file(openFile(path, true, false));
    return checkFile(file.handle, false, true, mode, error);
#endif
}

bool verifySecureFilePermissions(const fs::path& path, std::string* error) {
    if (!validPath(path)) {
        return fileError(error, "Invalid file path");
    }
    File file(openFile(path, false, false));
    return checkFile(file.handle, true, false, 0, error);
}

bool readSecureFileBounded(const fs::path& path, std::size_t max_bytes, bool require_strict_perms,
                           std::string* out_bytes, std::string* error) {
    if (!out_bytes) {
        return fileError(error, "Missing file output");
    }
    out_bytes->clear();
    if (!validPath(path)) {
        return fileError(error, "Invalid file path");
    }
    File file(openFile(path, false, true));
    if (!checkFile(file.handle, require_strict_perms, false, 0, error)) {
        return false;
    }
    // Read directly into the caller's buffer so secret material is never
    // left in a scratch buffer or a discarded string allocation.
#ifdef _WIN32
    LARGE_INTEGER length{};
    if (!::GetFileSizeEx(file.handle, &length) || length.QuadPart < 0) {
        return systemError(error, "Get file size");
    }
    const auto size = static_cast<uint64_t>(length.QuadPart);
#else
    struct stat st{};
    if (::fstat(file.handle, &st) != 0 || st.st_size < 0) {
        return systemError(error, "Get file size");
    }
    const auto size = static_cast<uint64_t>(st.st_size);
#endif
    if (size > max_bytes || size > out_bytes->max_size()) {
        return fileError(error, "File exceeds byte limit");
    }
    out_bytes->resize(static_cast<std::size_t>(size));
    const auto discard = [&] {
        OPENSSL_cleanse(out_bytes->data(), out_bytes->size());
        out_bytes->clear();
    };
    std::size_t offset = 0;
    for (;;) {
        // Probe for growth even when the file was initially empty.
        char extra = 0;
        const auto remaining = out_bytes->size() - offset;
        char* dst = remaining ? out_bytes->data() + offset : &extra;
        const auto count = remaining ? std::min<std::size_t>(remaining, 1U << 20) : 1U;
#ifdef _WIN32
        DWORD n = 0;
        if (!::ReadFile(file.handle, dst, static_cast<DWORD>(count), &n, nullptr)) {
            discard();
            return systemError(error, "Read file");
        }
#else
        const auto n = ::read(file.handle, dst, count);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            discard();
            return systemError(error, "Read file");
        }
#endif
        if (!remaining) {
            OPENSSL_cleanse(&extra, sizeof(extra));
            if (!n) {
                return true;
            }
        }
        if (!remaining || !n) {
            discard();
            return fileError(error, "File size changed while reading");
        }
        offset += static_cast<std::size_t>(n);
    }
}

bool syncParentDirectory(const fs::path& path, std::string* error) {
    if (!validPath(path)) {
        return fileError(error, "Invalid file path");
    }
    if (const auto hook = detail::g_publication_sync_hook.load(); hook && !hook(path)) {
        return fileError(error, "Publication sync failed");
    }
#ifdef _WIN32
    // Publication uses MOVEFILE_WRITE_THROUGH. Windows has no directory fsync.
    return true;
#else
    return syncDirectory(path.has_parent_path() ? path.parent_path() : fs::path("."), error);
#endif
}

namespace {

struct TempPath {
    fs::path path;
    bool remove = false;

    ~TempPath() {
        if (remove) {
#ifdef _WIN32
            ::DeleteFileW(path.c_str());
#else
            ::unlink(path.c_str());
#endif
        }
    }
};

bool writeAndFlush(Handle handle, std::span<const uint8_t> bytes, std::string* error) {
    while (!bytes.empty()) {
        const auto count = std::min<std::size_t>(bytes.size(), 1U << 20);
#ifdef _WIN32
        DWORD n = 0;
        if (!::WriteFile(handle, bytes.data(), static_cast<DWORD>(count), &n, nullptr) || !n) {
            return systemError(error, "Write temporary file");
        }
#else
        const auto n = ::write(handle, bytes.data(), count);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return systemError(error, "Write temporary file");
        }
#endif
        bytes = bytes.subspan(static_cast<std::size_t>(n));
    }
#ifdef _WIN32
    return ::FlushFileBuffers(handle) || systemError(error, "Flush temporary file");
#else
    return flushFile(handle) || systemError(error, "Sync temporary file");
#endif
}

} // namespace

bool writeFileAtomicallySecure(const fs::path& path, std::span<const uint8_t> bytes,
                               bool overwrite_existing, std::string* error) {
    if (!validPath(path) || !path.has_filename()) {
        return fileError(error, "Invalid destination");
    }
    uint64_t nonce{};
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&nonce), sizeof(nonce)) != 1) {
        return fileError(error, "Cannot generate temporary filename");
    }
    TempPath temp{path.parent_path() / (".tmp." + std::to_string(nonce))};
#ifdef _WIN32
    OwnerAccess owner;
    if (!owner.init()) {
        return systemError(error, "Create owner DACL");
    }
    File file(::CreateFileW(temp.path.c_str(), GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0,
                            &owner.attributes, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
#else
    File file(::open(temp.path.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600));
#endif
    if (file.handle == invalidHandle) {
        return systemError(error, "Create temporary file");
    }
    temp.remove = true;
#ifdef _WIN32
    const auto published = identityOf(file.handle);
    if (!published.valid) {
        return systemError(error, "Inspect temporary file");
    }
#else
    struct stat st{};
    if (::fchmod(file.handle, 0600) != 0 || ::fstat(file.handle, &st) != 0) {
        return systemError(error, "Secure temporary file");
    }
    const auto published = identityOf(st);
#endif
    if (!writeAndFlush(file.handle, bytes, error)) {
        return false;
    }
    if (!closeFile(file.detach())) {
        return systemError(error, "Close temporary file");
    }
    // Preserve the previous file until publication succeeds when the
    // filesystem supports hard links.
    TempPath backup{temp.path};
    backup.path += ".old";
    bool replacedWithoutBackup = false;
#ifdef _WIN32
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        if (::GetLastError() != ERROR_FILE_NOT_FOUND) {
            return systemError(error, "Inspect destination");
        }
    } else if (attrs & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) {
        return fileError(error, "Refusing to replace a reparse point or directory");
    } else if (overwrite_existing) {
        if (::CreateHardLinkW(backup.path.c_str(), path.c_str(), nullptr)) {
            backup.remove = true;
        } else if (::GetLastError() == ERROR_NOT_SUPPORTED ||
                   ::GetLastError() == ERROR_INVALID_FUNCTION) {
            replacedWithoutBackup = true;
        } else {
            return systemError(error, "Preserve previous file");
        }
    }
    const DWORD flags = MOVEFILE_WRITE_THROUGH | (overwrite_existing ? MOVEFILE_REPLACE_EXISTING : 0);
    if (!::MoveFileExW(temp.path.c_str(), path.c_str(), flags)) {
        return systemError(error, "Publish temporary file");
    }
#else
    if (overwrite_existing) {
        if (::lstat(path.c_str(), &st) == 0) {
            if (!S_ISREG(st.st_mode)) {
                return fileError(error, "Refusing to replace a non-regular file");
            }
            if (::link(path.c_str(), backup.path.c_str()) == 0) {
                backup.remove = true;
            } else if (errno == EPERM || errno == EOPNOTSUPP || errno == EXDEV
#ifdef ENOTSUP
                       || errno == ENOTSUP
#endif
            ) {
                replacedWithoutBackup = true;
            } else {
                return systemError(error, "Preserve previous file");
            }
        } else if (errno != ENOENT) {
            return systemError(error, "Inspect destination");
        }
        if (::rename(temp.path.c_str(), path.c_str()) != 0) {
            return systemError(error, "Replace file");
        }
    } else {
        if (::link(temp.path.c_str(), path.c_str()) != 0) {
            return systemError(error, "Publish file");
        }
        if (::unlink(temp.path.c_str()) != 0) {
            systemError(error, "Unlink temporary file");
            if (pathIdentity(path) == published) {
                ::unlink(path.c_str());
            }
            return false;
        }
    }
#endif
    temp.remove = false;
    if (!syncParentDirectory(path, error)) {
        if (replacedWithoutBackup) {
            // Unlinking here would lose both versions.
            if (error) {
                error->append(" (replacement published, rollback unavailable)");
            }
            return false;
        }
        if (pathIdentity(path) == published) {
#ifdef _WIN32
            const bool restored =
                backup.remove ? ::MoveFileExW(backup.path.c_str(), path.c_str(),
                                              MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != 0
                              : ::DeleteFileW(path.c_str()) != 0;
#else
            const bool restored = backup.remove ? ::rename(backup.path.c_str(), path.c_str()) == 0
                                                : ::unlink(path.c_str()) == 0;
#endif
            backup.remove = false; // Retain the backup if recovery itself failed.
            if (!restored && error) {
                error->append(" (rollback failed)");
            }
        }
        return false;
    }
    return true;
}

} // namespace spamsheriff::core
