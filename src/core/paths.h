#pragma once

#include <filesystem>
#include <optional>
#include <string_view>

namespace spamkiller::core {

// Installs process-wide runtime safety handlers (SIG_IGN on SIGPIPE). Idempotent and thread-safe.
void initProcessRuntime() noexcept;

// Resolves directory containing the running executable (via /proc/self/exe on Linux).
[[nodiscard]] std::optional<std::filesystem::path> resolveExecutableDir();

// Deterministically resolves an asset under data/:
//   1. $SPAMKILLER_DATA_DIR/<rel>
//   2. <exe_dir>/<rel> and <exe_dir>/data/<rel>
//   3. <exe_dir>/../share/spamkiller/<rel> and <exe_dir>/../share/spamkiller/data/<rel>
//   4. Compile-time dev data directory fallback (SPAMKILLER_DEV_DATA_DIR)
// Accepts either "public_suffix_list.dat" or "data/public_suffix_list.dat".
[[nodiscard]] std::optional<std::filesystem::path> resolveAssetPath(std::string_view relative_path);

// Deterministically resolves the whodis-gui-engine binary path:
//   1. $SPAMKILLER_WHODIS_ENGINE
//   2. <exe_dir>/whodis-gui-engine
//   3. <exe_dir>/../share/spamkiller/whodis-gui-engine
//   4. Compile-time build bin directory fallback (SPAMKILLER_BUILD_BIN_DIR)
[[nodiscard]] std::optional<std::filesystem::path> resolveWhodisEnginePath();

// Returns the default runtime state directory ($SPAMKILLER_STATE_DIR -> $XDG_DATA_HOME/spamkiller -> $HOME/.local/share/spamkiller).
[[nodiscard]] std::filesystem::path defaultDataDir();

// Ensures directory exists and applies strict POSIX permissions (default 0700).
[[nodiscard]] bool ensureSecureDir(const std::filesystem::path& dir, unsigned int mode = 0700U);

} // namespace spamkiller::core
