#include "cli/cli_runner.h"
#include "core/paths.h"

#if defined(SPAMKILLER_GUI_ENABLED) && SPAMKILLER_GUI_ENABLED && defined(SPAMKILLER_HAS_UI_SHELL) && SPAMKILLER_HAS_UI_SHELL
#include "ui/app_shell.h"
#endif

#include <iostream>

#ifndef SPAMKILLER_VERSION
#define SPAMKILLER_VERSION "0.1.0"
#endif

int main(int argc, char** argv) {
    spamkiller::core::initProcessRuntime();

    // Parse CLI flags strictly BEFORE any GUI, window, or GPU initialization so
    // headless execution succeeds even when DISPLAY and WAYLAND_DISPLAY are unset.
    const spamkiller::cli::CliOptions opts = spamkiller::cli::parseCliArgs(argc, argv);
    if (opts.help_requested) {
        spamkiller::cli::printCliUsage(std::cout);
        return 0;
    }
    if (opts.version_requested) {
        std::cout << "spamkiller " << SPAMKILLER_VERSION << "\n";
        return 0;
    }
    if (!opts.ok()) {
        std::cerr << "Error: " << opts.parse_error << "\n";
        return 2;
    }

#if defined(SPAMKILLER_GUI_ENABLED) && SPAMKILLER_GUI_ENABLED
    if (!opts.hasCliAction()) {
#if defined(SPAMKILLER_HAS_UI_SHELL) && SPAMKILLER_HAS_UI_SHELL
        return spamkiller::ui::runGuiShell(opts);
#else
        std::cout << "SPAMKILLER " << SPAMKILLER_VERSION
                  << " core initialized (GUI cockpit slice pending).\n";
        return 0;
#endif
    }
#endif

    return spamkiller::cli::runCli(opts, std::cout, std::cerr);
}
