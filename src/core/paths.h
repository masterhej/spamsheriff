#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace spamsheriff::core {

[[nodiscard]] std::string pathToUtf8(const std::filesystem::path& p);
[[nodiscard]] std::filesystem::path utf8ToPath(std::string_view utf8);

// Idempotent, process-wide SIGPIPE suppression or Winsock initialization.
void initProcessRuntime() noexcept;

[[nodiscard]] std::optional<std::filesystem::path> resolveExecutableDir();

// Search the environment override, executable and bundle resources, installed
// share directory and finally the optional development tree. Accepts "data/".
[[nodiscard]] std::optional<std::filesystem::path> resolveAssetPath(std::string_view relative_path);

// Search SPAMSHERIFF_WHODIS_ENGINE, adjacent and installed helpers, then the build tree.
[[nodiscard]] std::optional<std::filesystem::path> resolveWhodisEnginePath();

// SPAMSHERIFF_STATE_DIR overrides the platform's per-user data location.
[[nodiscard]] std::filesystem::path defaultDataDir();

// Reject a symlink or reparse point at the directory being secured.
[[nodiscard]] bool ensureSecureDir(const std::filesystem::path& dir, unsigned int mode = 0700U);

} // namespace spamsheriff::core
