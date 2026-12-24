#pragma once

#include "core/types.h"

#include <cstdint>
#include <filesystem>
#include <iosfwd>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spamsheriff::cli {

struct CliOptions {
    std::string program_name = "spamsheriff";
    bool help_requested = false;
    bool version_requested = false;
    bool dry_run = false;
    bool include_chain = false;
    bool send = false;
    bool imap_pull = false;
    bool watch = false;
    bool json_output = false;

    std::optional<std::filesystem::path> analyze_path;
    std::optional<std::filesystem::path> calibrate_mailhosts_dir;
    std::optional<std::filesystem::path> arf_out_dir;
    std::optional<std::filesystem::path> data_dir;
    std::optional<std::filesystem::path> watch_dir;
    std::optional<std::filesystem::path> smtp_ca_file;
    std::optional<std::string> smtp_verify_host;

    core::OpSecMode opsec_mode = core::OpSecMode::Passive;
    int64_t smtp_profile_id = 0;
    int64_t imap_profile_id = 0;
    std::string imap_folder = "INBOX";

    std::vector<std::filesystem::path> positional_paths;
    std::string parse_error;
    bool resume = false;
    bool oauth_import = false;

    [[nodiscard]] bool ok() const noexcept { return parse_error.empty(); }

    [[nodiscard]] bool hasCliAction() const noexcept {
        return help_requested || version_requested || analyze_path.has_value() ||
               calibrate_mailhosts_dir.has_value() || arf_out_dir.has_value() || watch_dir.has_value() ||
               dry_run || send || resume || oauth_import || imap_pull || watch || json_output ||
               !positional_paths.empty();
    }
};

void printCliUsage(std::ostream& out, std::string_view program_name);

// Includes the program name at args[0]. All arguments are UTF-8.
[[nodiscard]] CliOptions parseCliArgs(const std::vector<std::string>& args);

// Executes headless CLI operations with zero GUI/window/GPU dependencies.
[[nodiscard]] int runCli(
    const CliOptions& opts,
    std::ostream& stdout_stream,
    std::ostream& stderr_stream);

} // namespace spamsheriff::cli
