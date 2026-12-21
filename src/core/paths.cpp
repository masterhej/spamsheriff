#include "core/paths.h"

#include <csignal>
#include <cstdlib>
#include <mutex>
#include <string>
#include <system_error>
#include <vector>

#if defined(__linux__) || defined(__unix__)
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace spamsheriff::core {

namespace {

std::string_view stripLeadingDataPrefix(std::string_view rel) noexcept {
    constexpr std::string_view kPrefix = "data/";
    if (rel.size() >= kPrefix.size() && rel.substr(0, kPrefix.size()) == kPrefix) {
        return rel.substr(kPrefix.size());
    }
    return rel;
}

bool isRegularFileExists(const std::filesystem::path& p) {
    std::error_code ec;
    return std::filesystem::is_regular_file(p, ec) && !ec;
}

} // namespace

void initProcessRuntime() noexcept {
    static std::once_flag once;
    std::call_once(once, []() {
#if defined(SIGPIPE)
        std::signal(SIGPIPE, SIG_IGN);
#endif
    });
}

std::optional<std::filesystem::path> resolveExecutableDir() {
#if defined(__linux__)
    std::vector<char> buf(4096);
    for (int attempt = 0; attempt < 4; ++attempt) {
        const ssize_t len = ::readlink("/proc/self/exe", buf.data(), buf.size() - 1);
        if (len < 0) {
            return std::nullopt;
        }
        if (static_cast<std::size_t>(len) < buf.size() - 1) {
            buf[static_cast<std::size_t>(len)] = '\0';
            return std::filesystem::path(buf.data()).parent_path();
        }
        buf.resize(buf.size() * 2);
    }
#endif
    return std::nullopt;
}

std::optional<std::filesystem::path> resolveAssetPath(std::string_view relative_path) {
    if (relative_path.empty()) {
        return std::nullopt;
    }

    const std::string_view rel_clean = stripLeadingDataPrefix(relative_path);
    if (rel_clean.empty()) {
        return std::nullopt;
    }

    std::vector<std::filesystem::path> candidates;

    // 1. Explicit SPAMSHERIFF_DATA_DIR override
    if (const char* env_dir = std::getenv("SPAMSHERIFF_DATA_DIR");
        env_dir != nullptr && env_dir[0] != '\0') {
        const std::filesystem::path base(env_dir);
        candidates.push_back(base / rel_clean);
        candidates.push_back(base / "data" / rel_clean);
    }

    // 2 & 3. Executable-relative paths
    if (const auto exe_dir = resolveExecutableDir(); exe_dir.has_value()) {
        candidates.push_back(*exe_dir / rel_clean);
        candidates.push_back(*exe_dir / "data" / rel_clean);
        const auto share_dir = *exe_dir / ".." / "share" / "spamsheriff";
        candidates.push_back(share_dir / rel_clean);
        candidates.push_back(share_dir / "data" / rel_clean);
    }

    // 4. Compile-time dev data directory fallback
#ifdef SPAMSHERIFF_DEV_DATA_DIR
    {
        const std::filesystem::path dev_dir(SPAMSHERIFF_DEV_DATA_DIR);
        candidates.push_back(dev_dir / rel_clean);
    }
#endif

    for (const auto& candidate : candidates) {
        if (isRegularFileExists(candidate)) {
            std::error_code ec;
            auto normalized = std::filesystem::weakly_canonical(candidate, ec);
            return ec ? candidate : normalized;
        }
    }

    return std::nullopt;
}

std::optional<std::filesystem::path> resolveWhodisEnginePath() {
    std::vector<std::filesystem::path> candidates;

    if (const char* env_bin = std::getenv("SPAMSHERIFF_WHODIS_ENGINE");
        env_bin != nullptr && env_bin[0] != '\0') {
        candidates.emplace_back(env_bin);
    }

    if (const auto exe_dir = resolveExecutableDir(); exe_dir.has_value()) {
        candidates.push_back(*exe_dir / "whodis-gui-engine");
        candidates.push_back(*exe_dir / ".." / "share" / "spamsheriff" / "whodis-gui-engine");
    }

#ifdef SPAMSHERIFF_BUILD_BIN_DIR
    candidates.push_back(std::filesystem::path(SPAMSHERIFF_BUILD_BIN_DIR) / "whodis-gui-engine");
#endif

    for (const auto& candidate : candidates) {
        if (isRegularFileExists(candidate)) {
            std::error_code ec;
            auto normalized = std::filesystem::weakly_canonical(candidate, ec);
            return ec ? candidate : normalized;
        }
    }

    return std::nullopt;
}

std::filesystem::path defaultDataDir() {
    if (const char* state_dir = std::getenv("SPAMSHERIFF_STATE_DIR");
        state_dir != nullptr && state_dir[0] != '\0') {
        return std::filesystem::path(state_dir);
    }
    if (const char* xdg_data = std::getenv("XDG_DATA_HOME");
        xdg_data != nullptr && xdg_data[0] != '\0') {
        return std::filesystem::path(xdg_data) / "spamsheriff";
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && home[0] != '\0') {
        return std::filesystem::path(home) / ".local" / "share" / "spamsheriff";
    }
    return std::filesystem::current_path() / "spamsheriff_data";
}

bool ensureSecureDir(const std::filesystem::path& dir, unsigned int mode) {
    if (dir.empty()) {
        return false;
    }
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec)) {
        if (!std::filesystem::create_directories(dir, ec) && ec) {
            return false;
        }
    } else if (!std::filesystem::is_directory(dir, ec) || ec) {
        return false;
    }

#if defined(__linux__) || defined(__unix__)
    if (::chmod(dir.c_str(), static_cast<mode_t>(mode)) != 0) {
        return false;
    }
#else
    (void)mode;
#endif
    return true;
}

} // namespace spamsheriff::core
