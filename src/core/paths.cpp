#include "core/paths.h"

#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <system_error>
#include <vector>

#ifdef _WIN32
#include "core/platform_file.h"
#include <winsock2.h>
#include <windows.h>
#include <shlobj.h>
#include <cstdio>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif
#endif

namespace spamsheriff::core {
namespace fs = std::filesystem;

std::string pathToUtf8(const fs::path& p) {
    const auto bytes = p.u8string();
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

fs::path utf8ToPath(std::string_view utf8) {
    if (utf8.empty()) {
        return {};
    }
    std::u8string bytes(utf8.size(), u8'\0');
    std::memcpy(bytes.data(), utf8.data(), utf8.size());
    return fs::path(bytes);
}

namespace {

fs::path environmentPath(const char* name) {
#ifdef _WIN32
    const auto* value = ::_wgetenv(utf8ToPath(name).c_str());
#else
    const auto* value = std::getenv(name);
#endif
    return value ? fs::path(value) : fs::path{};
}

std::optional<fs::path> firstRegularFile(const std::vector<fs::path>& candidates) {
    for (const auto& candidate : candidates) {
        std::error_code ec;
        if (fs::is_regular_file(candidate, ec)) {
            auto canonical = fs::weakly_canonical(candidate, ec);
            return ec ? candidate : canonical;
        }
    }
    return std::nullopt;
}

} // namespace

void initProcessRuntime() noexcept {
    static const bool initialized = [] {
#ifdef _WIN32
        WSADATA wsa{};
        const int rc = ::WSAStartup(MAKEWORD(2, 2), &wsa);
        if (rc != 0 || wsa.wVersion != MAKEWORD(2, 2) || std::atexit([] { ::WSACleanup(); }) != 0) {
            if (rc == 0) {
                ::WSACleanup();
            }
            std::fprintf(stderr, "Winsock 2.2 initialization failed (%d)\n", rc);
            std::exit(EXIT_FAILURE);
        }
#else
        std::signal(SIGPIPE, SIG_IGN);
#endif
        return true;
    }();
    (void)initialized;
}

std::optional<fs::path> resolveExecutableDir() {
#ifdef _WIN32
    std::vector<wchar_t> buf(512);
    while (buf.size() <= 32768) {
        const auto n = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) {
            break;
        }
        if (n < buf.size()) {
            return fs::path(buf.data(), buf.data() + n).parent_path();
        }
        buf.resize(buf.size() * 2);
    }
#elif defined(__APPLE__)
    uint32_t len = 0;
    (void)::_NSGetExecutablePath(nullptr, &len);
    std::vector<char> buf(len);
    if (len && ::_NSGetExecutablePath(buf.data(), &len) == 0) {
        std::error_code ec;
        const auto exe = fs::weakly_canonical(buf.data(), ec);
        if (!ec) {
            return exe.parent_path();
        }
    }
#elif defined(__linux__)
    std::error_code ec;
    const auto exe = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        return exe.parent_path();
    }
#endif
    return std::nullopt;
}

std::optional<fs::path> resolveAssetPath(std::string_view relative_path) {
    if (relative_path.starts_with("data/")) {
        relative_path.remove_prefix(5);
    }
    if (relative_path.empty() || relative_path.find('\0') != relative_path.npos) {
        return std::nullopt;
    }
    const auto rel = utf8ToPath(relative_path);
    if (rel.has_root_path()) {
        return std::nullopt;
    }
    std::vector<fs::path> candidates;
    if (const auto base = environmentPath("SPAMSHERIFF_DATA_DIR"); !base.empty()) {
        candidates.push_back(base / rel);
        candidates.push_back(base / "data" / rel);
    }
    if (const auto exe = resolveExecutableDir()) {
        candidates.push_back(*exe / rel);
        candidates.push_back(*exe / "data" / rel);
#ifdef __APPLE__
        const auto resources = exe->parent_path() / "Resources";
        candidates.push_back(resources / "data" / rel);
        candidates.push_back(resources / rel);
#endif
        const auto share = exe->parent_path() / "share" / "spamsheriff";
        candidates.push_back(share / rel);
        candidates.push_back(share / "data" / rel);
    }
#ifdef SPAMSHERIFF_DEV_DATA_DIR
    candidates.push_back(utf8ToPath(SPAMSHERIFF_DEV_DATA_DIR) / rel);
#endif
    return firstRegularFile(candidates);
}

std::optional<fs::path> resolveWhodisEnginePath() {
#ifdef _WIN32
    constexpr auto name = "whodis-gui-engine.exe";
#else
    constexpr auto name = "whodis-gui-engine";
#endif
    std::vector<fs::path> candidates;
    if (auto path = environmentPath("SPAMSHERIFF_WHODIS_ENGINE"); !path.empty()) {
        candidates.push_back(path);
    }
    if (const auto exe = resolveExecutableDir()) {
        candidates.push_back(*exe / name);
        const auto prefix = exe->parent_path();
#ifdef __APPLE__
        candidates.push_back(prefix / "Helpers" / name);
        // The installed CLI sits alongside the app bundle's parent directory.
        candidates.push_back(prefix / "SpamSheriff.app" / "Contents" / "Helpers" / name);
#elif !defined(_WIN32)
        candidates.push_back(prefix / "libexec" / "spamsheriff" / name);
        candidates.push_back(prefix / "lib" / "spamsheriff" / name);
#endif
        candidates.push_back(prefix / "share" / "spamsheriff" / name);
    }
#ifdef SPAMSHERIFF_BUILD_BIN_DIR
    candidates.push_back(utf8ToPath(SPAMSHERIFF_BUILD_BIN_DIR) / name);
#endif
    return firstRegularFile(candidates);
}

fs::path defaultDataDir() {
    if (auto path = environmentPath("SPAMSHERIFF_STATE_DIR"); !path.empty()) {
        return path;
    }
#ifdef _WIN32
    PWSTR raw = nullptr;
    const auto rc = ::SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &raw);
    const fs::path base = SUCCEEDED(rc) && raw ? fs::path(raw) : fs::path{};
    ::CoTaskMemFree(raw);
    if (!base.empty()) {
        return base / L"SpamSheriff";
    }
#elif defined(__APPLE__)
    if (auto home = environmentPath("HOME"); !home.empty()) {
        return home / "Library" / "Application Support" / "SpamSheriff";
    }
#else
    if (auto base = environmentPath("XDG_DATA_HOME"); !base.empty()) {
        return base / "spamsheriff";
    }
    if (auto home = environmentPath("HOME"); !home.empty()) {
        return home / ".local" / "share" / "spamsheriff";
    }
#endif
    return fs::current_path() / "spamsheriff_data";
}

bool ensureSecureDir(const fs::path& dir, unsigned int mode) {
    if (dir.empty() || dir.native().find(fs::path::value_type{}) != fs::path::string_type::npos) {
        return false;
    }
    auto path = dir;
    while (path.has_relative_path() &&
           (!path.has_filename() || (path.filename() == "." && path.has_parent_path()))) {
        path = path.parent_path();
    }
    if (path == path.root_path() || path.filename() == "..") {
        return false;
    }
#ifdef _WIN32
    (void)mode;
    return detail::ensureSecureWindowsDirectory(path);
#else
    const auto parent = path.parent_path();
    std::error_code ec;
    if (!parent.empty() && !fs::exists(parent, ec) && (ec || !ensureSecureDir(parent))) {
        return false;
    }
    if (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) {
        return false;
    }
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    struct stat st{};
    const bool ok = ::fstat(fd, &st) == 0 && st.st_uid == ::geteuid() &&
                    ::fchmod(fd, static_cast<mode_t>(mode)) == 0;
    return ::close(fd) == 0 && ok;
#endif
}

} // namespace spamsheriff::core
