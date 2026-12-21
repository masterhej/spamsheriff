#include "cli/cli_runner.h"
#include "core/paths.h"

#if SPAMSHERIFF_GUI_ENABLED && SPAMSHERIFF_HAS_UI_SHELL
#include "ui/app_shell.h"
#endif

#include <iostream>

int main(int argc, char** argv) {
    spamsheriff::core::initProcessRuntime();

    // Parse CLI flags strictly BEFORE any GUI, window, or GPU initialization so
    // headless execution succeeds even when DISPLAY and WAYLAND_DISPLAY are unset.
    const spamsheriff::cli::CliOptions opts = spamsheriff::cli::parseCliArgs(argc, argv);

#if SPAMSHERIFF_GUI_ENABLED && SPAMSHERIFF_HAS_UI_SHELL
    if (opts.ok() && !opts.hasCliAction()) {
        return spamsheriff::ui::runGuiShell(opts);
    }
#endif

    return spamsheriff::cli::runCli(opts, std::cout, std::cerr);
}
