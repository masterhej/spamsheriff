#include "cli/cli_runner.h"
#include "core/paths.h"

#if SPAMSHERIFF_GUI_ENABLED && SPAMSHERIFF_HAS_UI_SHELL
#include "ui/app_shell.h"
#endif

#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#include <memory>
#endif

namespace {

#ifdef _WIN32
void prepareCliOutput() {
#if SPAMSHERIFF_GUI_ENABLED
    // A GUI process can inherit one or both streams from a parent using pipes.
    // Only bind missing CRT streams to the console, leaving redirections intact.
    const bool need_out = ::_fileno(stdout) < 0;
    const bool need_err = ::_fileno(stderr) < 0;
    if ((need_out || need_err) && ::AttachConsole(ATTACH_PARENT_PROCESS)) {
        if (need_out && std::freopen("CONOUT$", "w", stdout)) std::cout.clear();
        if (need_err && std::freopen("CONOUT$", "w", stderr)) std::cerr.clear();
    }
#endif
    // Preserve LF in redirected JSON and version output.
    for (auto* stream : {stdout, stderr}) {
        const int fd = ::_fileno(stream);
        if (fd >= 0 && !::_isatty(fd)) (void)::_setmode(fd, _O_BINARY);
    }
}
#endif

int runMain(const std::vector<std::string>& args) {
    spamsheriff::core::initProcessRuntime();
    // Dispatch headless actions before any window or GPU initialization.
    const auto opts = spamsheriff::cli::parseCliArgs(args);
#if SPAMSHERIFF_GUI_ENABLED && SPAMSHERIFF_HAS_UI_SHELL
    if (opts.ok() && !opts.hasCliAction()) {
        return spamsheriff::ui::runGuiShell(opts);
    }
#endif
#ifdef _WIN32
    prepareCliOutput();
#endif
    return spamsheriff::cli::runCli(opts, std::cout, std::cerr);
}

#ifdef _WIN32
int runWideMain(int argc, wchar_t** argv) {
    std::vector<std::string> args;
    for (int i = 0; i < argc; ++i) {
        const int size = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1,
                                               nullptr, 0, nullptr, nullptr);
        if (size <= 0) return 2;
        auto& arg = args.emplace_back(static_cast<std::size_t>(size), '\0');
        if (!::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[i], -1,
                                   arg.data(), size, nullptr, nullptr)) return 2;
        arg.pop_back(); // trailing NUL included in the conversion
    }
    return runMain(args);
}
#endif

} // namespace

#ifdef _WIN32
#if SPAMSHERIFF_GUI_ENABLED
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    int argc = 0;
    std::unique_ptr<wchar_t*, decltype(&::LocalFree)> argv(
        ::CommandLineToArgvW(::GetCommandLineW(), &argc), &::LocalFree);
    return argv ? runWideMain(argc, argv.get()) : 2;
}
#else
int wmain(int argc, wchar_t** argv) {
    return runWideMain(argc, argv);
}
#endif
#else
int main(int argc, char** argv) {
    return runMain(std::vector<std::string>(argv, argv + argc));
}
#endif
