#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace spamsheriff::net {

struct ChildProcessOptions {
    std::filesystem::path executable;
    std::vector<std::string> args; // Excludes argv[0]. Arguments and environment are UTF-8.
    std::vector<std::pair<std::string, std::string>> env_overrides;
    std::vector<std::string> env_unset;
    bool inherit_env = true;
    bool search_path = false;
    // Persistent protocols may require a live stdout for their entire lifetime.
    bool terminate_on_stdout_close = false;
};

struct ChildProcessResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    bool timed_out = false;
    std::string error;
};

class ChildProcess {
public:
    using OutputCallback = std::function<void(std::string_view)>;
    using ExitCallback = std::function<void(int)>;

    ChildProcess() = default;
    ~ChildProcess();
    ChildProcess(ChildProcess&&) noexcept;
    ChildProcess& operator=(ChildProcess&&) noexcept;
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    // A nonzero child exit status is a completed run. Excess output is drained
    // and discarded. Launch, communication and timeout failures return false.
    [[nodiscard]] static bool runAndCapture(const ChildProcessOptions& opts,
                                            std::string_view stdin_data, std::size_t max_stdout,
                                            std::size_t max_stderr, std::chrono::milliseconds timeout,
                                            ChildProcessResult* out_result);

    // Output callbacks are serialized on worker threads. Views last for the
    // callback only. Exit follows the final output. Serialize start and moves
    // with other calls. Destruction cancels any remaining callbacks.
    [[nodiscard]] bool start(const ChildProcessOptions& opts, OutputCallback on_stdout,
                             OutputCallback on_stderr, ExitCallback on_exit,
                             std::string* error = nullptr);
    // Enqueue all bytes or reject them if closed or over the 64 MiB queue limit.
    [[nodiscard]] bool writeStdin(std::string_view bytes);
    void closeStdin() noexcept;
    void terminateGraceful(int timeout_ms) noexcept;
    void killNow() noexcept;
    // Request immediate termination and leave cleanup to the supervisor.
    // An already executing callback may still return after this call.
    void cancelAsync() noexcept;
    [[nodiscard]] bool isRunning() const noexcept;
    [[nodiscard]] int64_t pid() const noexcept;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
    std::thread supervisor_;
    void reset(bool wait = true) noexcept;
};

} // namespace spamsheriff::net
