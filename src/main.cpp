#include "core/paths.h"

#include <nuski/core/cli.h>

#include <iostream>
#include <string>

#ifndef SPAMKILLER_VERSION
#define SPAMKILLER_VERSION "0.1.0"
#endif

namespace {

void printUsage() {
    std::cout
        << "SPAMKILLER " << SPAMKILLER_VERSION << " — Native Forensic Email Abuse Investigator\n"
        << "Usage: spamkiller [options] [paths...]\n"
        << "Options:\n"
        << "  --analyze <path>              Analyze .eml/.mbox file or directory\n"
        << "  --dry-run                     Analyze and compose reports without sending SMTP\n"
        << "  --send                        Dispatch approved reports via configured SMTP profile\n"
        << "  --imap-pull                   Pull messages from configured IMAP profile\n"
        << "  --watch                       Monitor configured watch folder\n"
        << "  --calibrate-mailhosts <dir>   Calibrate trusted ingress mailhosts from good samples\n"
        << "  --arf-out <dir>               Write composed RFC 5965 ARF .eml drafts to directory\n"
        << "  --data-dir <dir>              Override runtime state directory\n"
        << "  --json                        Emit machine-readable JSON output\n"
        << "  --help                        Show this help message\n"
        << "  --version                     Show version information\n";
}

} // namespace

int main(int argc, char** argv) {
    spamkiller::core::initProcessRuntime();

    nuski::CliParser parser;
    parser.addFlag("dry-run");
    parser.addFlag("json");
    parser.addFlag("send");
    parser.addFlag("imap-pull");
    parser.addFlag("watch");
    parser.addOption("analyze");
    parser.addOption("arf-out");
    parser.addOption("calibrate-mailhosts");
    parser.addOption("data-dir");

    const nuski::CliResult parsed = parser.parse(argc, argv);
    if (parsed.helpRequested()) {
        printUsage();
        return 0;
    }
    if (parsed.versionRequested()) {
        std::cout << "spamkiller " << SPAMKILLER_VERSION << "\n";
        return 0;
    }
    if (!parsed) {
        std::cerr << "Error: " << parsed.error << "\n";
        return 2;
    }

#if defined(SPAMKILLER_GUI_ENABLED) && SPAMKILLER_GUI_ENABLED
    const bool cli_requested =
        parsed.has("analyze") || parsed.has("send") || parsed.has("imap-pull") ||
        parsed.has("watch") || parsed.has("calibrate-mailhosts") ||
        parsed.has("dry-run") || parsed.has("json");
    if (!cli_requested) {
        std::cout << "SPAMKILLER " << SPAMKILLER_VERSION
                  << " core initialized (GUI cockpit slice pending).\n";
        return 0;
    }
#endif

    std::cout << "SPAMKILLER " << SPAMKILLER_VERSION
              << " core initialized (CLI pipeline slice pending).\n";
    return 0;
}
