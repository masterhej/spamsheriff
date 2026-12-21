#pragma once

#include "core/paths.h"

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#include <unistd.h>
#endif

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace spamsheriff::test {

inline uint64_t currentPid() noexcept {
#ifdef _WIN32
    return ::GetCurrentProcessId();
#else
    return static_cast<uint64_t>(::getpid());
#endif
}

inline std::string utf8PathToString(const std::filesystem::path& path) {
    return core::pathToUtf8(path);
}

inline std::filesystem::path stringToUtf8Path(std::string_view utf8) {
    return core::utf8ToPath(utf8);
}

inline bool setEnvVar(const std::string& name, const std::string& value) {
    if (name.empty() || name.find('=') != name.npos || name.find('\0') != name.npos ||
        value.find('\0') != value.npos) {
        return false;
    }
#ifdef _WIN32
    return ::_wputenv_s(stringToUtf8Path(name).c_str(), stringToUtf8Path(value).c_str()) == 0;
#else
    return ::setenv(name.c_str(), value.c_str(), 1) == 0;
#endif
}

inline bool unsetEnvVar(const std::string& name) {
#ifdef _WIN32
    return setEnvVar(name, "");
#else
    return name.find('\0') == name.npos && ::unsetenv(name.c_str()) == 0;
#endif
}

class ScopedEnvVar {
public:
    ScopedEnvVar(std::string name, std::optional<std::string> value) : name_(std::move(name)) {
#ifdef _WIN32
        if (const auto* prior = ::_wgetenv(stringToUtf8Path(name_).c_str())) {
            old_ = utf8PathToString(prior);
        }
#else
        if (const auto* prior = std::getenv(name_.c_str())) {
            old_ = prior;
        }
#endif
        changed_ = value ? setEnvVar(name_, *value) : unsetEnvVar(name_);
    }

    ScopedEnvVar(std::string name, const char* value)
        : ScopedEnvVar(std::move(name), value ? std::optional<std::string>(value) : std::nullopt) {}

    ~ScopedEnvVar() {
        if (changed_) {
            if (old_) {
                setEnvVar(name_, *old_);
            } else {
                unsetEnvVar(name_);
            }
        }
    }

    ScopedEnvVar(const ScopedEnvVar&) = delete;
    ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;

private:
    std::string name_;
    std::optional<std::string> old_;
    bool changed_ = false;
};

inline std::string pythonExecutable() {
#ifdef SPAMSHERIFF_PYTHON_EXE
    return SPAMSHERIFF_PYTHON_EXE;
#elif defined(_WIN32)
    return "python";
#else
    return "python3";
#endif
}

inline double peakMemoryMiB() noexcept {
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    counters.cb = sizeof(counters);
    return ::GetProcessMemoryInfo(::GetCurrentProcess(), &counters, counters.cb)
               ? static_cast<double>(counters.PeakWorkingSetSize) / (1024.0 * 1024.0)
               : 0.0;
#else
    rusage usage{};
    if (::getrusage(RUSAGE_SELF, &usage) != 0) {
        return 0.0;
    }
#ifdef __APPLE__
    return static_cast<double>(usage.ru_maxrss) / (1024.0 * 1024.0);
#else
    return static_cast<double>(usage.ru_maxrss) / 1024.0;
#endif
#endif
}

inline std::size_t openDescriptorCount() {
#ifdef _WIN32
    DWORD count = 0;
    return ::GetProcessHandleCount(::GetCurrentProcess(), &count) ? count : 0;
#else
#ifdef __APPLE__
    constexpr auto directory = "/dev/fd";
#else
    constexpr auto directory = "/proc/self/fd";
#endif
    std::error_code ec;
    std::size_t count = 0;
    for (std::filesystem::directory_iterator it(directory, ec), end; !ec && it != end;
         it.increment(ec)) {
        ++count;
    }
    // Exclude the descriptor held by the iterator.
    return ec || !count ? 0 : count - 1;
#endif
}

} // namespace spamsheriff::test
