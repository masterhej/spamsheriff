#include "net/child_process.h"

#include "core/paths.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <deque>
#include <map>
#include <mutex>
#include <stdexcept>
#include <system_error>

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <crt_externs.h>
#else
extern char** environ;
#endif
#endif

namespace spamsheriff::net {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
constexpr std::size_t maxQueued = 64U * 1024 * 1024;
constexpr std::size_t chunkSize = 16384;
constexpr auto drainIdleTimeout = 250ms;
thread_local const void* callbackOwner = nullptr;

void validateOptions(const ChildProcessOptions& opts) {
    const auto valid = [](std::string_view s) { return s.find('\0') == s.npos; };
    const auto key = [&](std::string_view s) {
        return !s.empty() && valid(s) && s.find('=') == s.npos;
    };
    if (opts.executable.empty() || !valid(core::pathToUtf8(opts.executable)) ||
        !std::all_of(opts.args.begin(), opts.args.end(), valid) ||
        !std::all_of(opts.env_unset.begin(), opts.env_unset.end(), key)) {
        throw std::invalid_argument("Invalid executable, argument or environment variable");
    }
    for (const auto& [name, value] : opts.env_overrides) {
        if (!key(name) || !valid(value)) {
            throw std::invalid_argument("Invalid environment override");
        }
    }
}

#ifdef _WIN32

void checkWin(BOOL success) {
    if (!success) {
        throw std::system_error(static_cast<int>(::GetLastError()), std::system_category());
    }
}

struct Handle {
    HANDLE value = nullptr;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }
    void reset() {
        if (value) {
            ::CloseHandle(std::exchange(value, nullptr));
        }
    }
};

std::wstring wide(std::string_view text) {
    return core::utf8ToPath(text).native();
}

struct IgnoreCase {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
        return ::CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    }
};

std::wstring environmentBlock(const ChildProcessOptions& opts) {
    std::map<std::wstring, std::wstring, IgnoreCase> vars;
    if (opts.inherit_env) {
        std::unique_ptr<wchar_t, decltype(&::FreeEnvironmentStringsW)> block(::GetEnvironmentStringsW(),
                                                                             ::FreeEnvironmentStringsW);
        checkWin(block != nullptr);
        for (auto* p = block.get(); *p;) {
            std::wstring_view entry(p);
            // Drive-current-directory entries have a leading '='.
            auto sep = entry.find(L'=', 1);
            if (sep != entry.npos) {
                vars.emplace(entry.substr(0, sep), entry.substr(sep + 1));
            }
            p += entry.size() + 1;
        }
    }
    for (const auto& name : opts.env_unset) {
        vars.erase(wide(name));
    }
    for (const auto& [name, value] : opts.env_overrides) {
        vars[wide(name)] = wide(value);
    }
    std::wstring result;
    for (const auto& [name, value] : vars) {
        result += name + L"=" + value;
        result.push_back(L'\0');
    }
    result.push_back(L'\0'); // std::wstring also supplies its final NUL.
    return result;
}

// Escape quotes and trailing backslashes according to the Windows CRT argv rules.
std::wstring quoteArgument(std::wstring_view arg) {
    std::wstring out(1, L'"');
    std::size_t slashes = 0;
    for (wchar_t c : arg) {
        if (c == L'\\') {
            ++slashes;
            continue;
        }
        out.append(c == L'"' ? slashes * 2 + 1 : slashes, L'\\');
        out += c;
        slashes = 0;
    }
    out.append(slashes * 2, L'\\');
    out += L'"';
    return out;
}

struct AttributeList {
    std::vector<unsigned char> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr;

    AttributeList() {
        SIZE_T size = 0;
        ::InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
        storage.resize(size);
        list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
        checkWin(::InitializeProcThreadAttributeList(list, 1, 0, &size));
    }
    ~AttributeList() { ::DeleteProcThreadAttributeList(list); }
};

struct Process {
    Handle pipes[3];
    Handle process;
    Handle job;
    DWORD id = 0;

    void launch(const ChildProcessOptions& opts) {
        auto exe = opts.executable;
        if (opts.search_path && !exe.has_parent_path()) {
            std::wstring path(32768, L'\0');
            DWORD n = ::SearchPathW(nullptr, exe.c_str(), L".exe", static_cast<DWORD>(path.size()),
                                    path.data(), nullptr);
            checkWin(n && n < path.size());
            path.resize(n);
            exe = path;
        }
        std::wstring cmd = quoteArgument(exe.native());
        for (const auto& arg : opts.args) {
            cmd += L' ';
            cmd += quoteArgument(wide(arg));
        }
        auto env = environmentBlock(opts);

        job.value = ::CreateJobObjectW(nullptr, nullptr);
        checkWin(job.value != nullptr);
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        checkWin(::SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits,
                                           sizeof(limits)));

        Handle ends[3];
        HANDLE child[3]{};
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        for (int i = 0; i < 3; ++i) {
            auto* parent = &pipes[i].value;
            auto* end = &ends[i].value;
            checkWin(::CreatePipe(i ? parent : end, i ? end : parent, &security, 0));
            checkWin(::SetHandleInformation(*parent, HANDLE_FLAG_INHERIT, 0));
            child[i] = *end;
        }
        AttributeList attrs;
        checkWin(::UpdateProcThreadAttribute(attrs.list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, child,
                                             sizeof(child), nullptr, nullptr));
        STARTUPINFOEXW startup{};
        startup.lpAttributeList = attrs.list;
        auto& si = startup.StartupInfo;
        si.cb = sizeof(startup);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = child[0];
        si.hStdOutput = child[1];
        si.hStdError = child[2];
        PROCESS_INFORMATION pi{};
        checkWin(::CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, TRUE,
                                  EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT |
                                      CREATE_NO_WINDOW | CREATE_SUSPENDED,
                                  env.data(), nullptr, &si, &pi));
        process.value = pi.hProcess;
        Handle thread;
        thread.value = pi.hThread;
        if (!::AssignProcessToJobObject(job.value, pi.hProcess) ||
            ::ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
            const auto code = ::GetLastError();
            ::TerminateProcess(pi.hProcess, 1);
            throw std::system_error(static_cast<int>(code), std::system_category());
        }
        id = pi.dwProcessId;
    }

    void signal(bool force) {
        if (force) {
            ::TerminateJobObject(job.value, 1);
        }
    }

    bool wait(int& code, bool block) {
        if (::WaitForSingleObject(process.value, block ? INFINITE : 0) == WAIT_TIMEOUT) {
            return false;
        }
        DWORD rc = 0;
        code = ::GetExitCodeProcess(process.value, &rc) ? static_cast<int>(rc) : -1;
        job.reset();
        process.reset();
        return true;
    }
};

#else

void checkPosix(int code) {
    if (code) {
        throw std::system_error(code, std::generic_category());
    }
}

struct Handle {
    int value = -1;
    Handle() = default;
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { reset(); }
    void reset() {
        if (value >= 0) {
            ::close(std::exchange(value, -1));
        }
    }
};

struct SpawnActions {
    posix_spawn_file_actions_t actions{};
    SpawnActions() { checkPosix(::posix_spawn_file_actions_init(&actions)); }
    ~SpawnActions() { ::posix_spawn_file_actions_destroy(&actions); }
};

struct SpawnAttributes {
    posix_spawnattr_t attr{};
    SpawnAttributes() { checkPosix(::posix_spawnattr_init(&attr)); }
    ~SpawnAttributes() { ::posix_spawnattr_destroy(&attr); }
};

std::vector<std::string> environmentStrings(const ChildProcessOptions& opts) {
    std::map<std::string, std::string> vars;
    if (opts.inherit_env) {
#ifdef __APPLE__
        char** env = *_NSGetEnviron();
#else
        char** env = environ;
#endif
        for (; env && *env; ++env) {
            std::string_view entry(*env);
            const auto sep = entry.find('=');
            if (sep != entry.npos) {
                vars.emplace(entry.substr(0, sep), entry.substr(sep + 1));
            }
        }
    }
    for (const auto& name : opts.env_unset) {
        vars.erase(name);
    }
    for (const auto& [name, value] : opts.env_overrides) {
        vars[name] = value;
    }
    std::vector<std::string> result;
    for (const auto& [name, value] : vars) {
        result.push_back(name + "=" + value);
    }
    return result;
}

void prepareFd(int& fd) {
    // Avoid collisions with dup2 when the parent started with closed stdio.
    if (fd <= STDERR_FILENO) {
        const int copy = ::fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (copy < 0) {
            checkPosix(errno);
        }
        ::close(std::exchange(fd, copy));
    } else if (::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) {
        checkPosix(errno);
    }
}

struct Process {
    Handle pipes[3];
    pid_t id = -1;

    void launch(const ChildProcessOptions& opts) {
        SpawnActions actions;
        Handle ends[3];
        for (int i = 0; i < 3; ++i) {
            int pair[2];
#ifdef __linux__
            if (::pipe2(pair, O_CLOEXEC) != 0) {
#else
            if (::pipe(pair) != 0) {
#endif
                checkPosix(errno);
            }
            auto& fd = pipes[i].value;
            fd = pair[i ? 0 : 1];
            ends[i].value = pair[i ? 1 : 0];
            prepareFd(fd);
            prepareFd(ends[i].value);
            if (::fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
                checkPosix(errno);
            }
            checkPosix(::posix_spawn_file_actions_adddup2(&actions.actions, ends[i].value, i));
        }
        SpawnAttributes attributes;
        checkPosix(::posix_spawnattr_setpgroup(&attributes.attr, 0));
        short flags = POSIX_SPAWN_SETPGROUP;
#ifdef __APPLE__
        // Concurrent launches must not inherit a pipe between pipe() and fcntl().
        flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#endif
        checkPosix(::posix_spawnattr_setflags(&attributes.attr, flags));

        auto env = environmentStrings(opts);
        std::vector<char*> envp;
        for (auto& entry : env) {
            envp.push_back(entry.data());
        }
        envp.push_back(nullptr);
        std::vector<char*> argv{const_cast<char*>(opts.executable.c_str())};
        for (const auto& arg : opts.args) {
            argv.push_back(const_cast<char*>(arg.c_str()));
        }
        argv.push_back(nullptr);
        const auto spawn = opts.search_path ? ::posix_spawnp : ::posix_spawn;
        checkPosix(spawn(&id, opts.executable.c_str(), &actions.actions, &attributes.attr, argv.data(),
                         envp.data()));
    }

    void signal(bool force) { ::kill(-id, force ? SIGKILL : SIGTERM); }

    bool wait(int& code, bool block) {
        int status = 0;
        pid_t rc;
        do {
            rc = ::waitpid(id, &status, block ? 0 : WNOHANG);
        } while (rc < 0 && errno == EINTR);
        if (rc == 0) {
            return false;
        }
        code = rc > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        return true;
    }
};
#endif

} // namespace

struct ChildProcess::Impl {
    Process process;
    std::mutex mutex;
    std::condition_variable changed;
    std::mutex callbacks;
    OutputCallback output[2];
    ExitCallback exit;
    std::thread workers[3];
#ifdef _WIN32
    Handle ioThreads[3];
#endif
    std::deque<std::string> queue;
    std::size_t queued = 0; // Includes the chunk currently being written.
    bool terminateOnStdoutClose = false;
    bool inputClosed = false;
    bool inputFailed = false;
    bool ioFailed = false;
    bool completed = false;
    int active = 0;
    int delivering = 0;
    Clock::time_point lastOutput{};
    Clock::time_point forceAt = Clock::time_point::max();
    std::atomic<bool> reaped{false};
    std::atomic<bool> cancel{false};
    std::atomic<bool> abandoned{false};

    void stop(bool force, int grace = 0) {
        std::lock_guard lock(mutex);
        inputClosed = true;
        if (!reaped) {
            process.signal(force);
            forceAt = force ? Clock::time_point::max()
                            : std::min(forceAt, Clock::now() + std::chrono::milliseconds(grace));
        }
        changed.notify_all();
    }

    template <class Callback, class Arg> void invoke(Callback& fn, Arg arg) {
        std::lock_guard lock(callbacks);
        if (fn && !abandoned) {
            callbackOwner = this;
            try {
                fn(arg);
            } catch (...) {
                abandoned = true;
                stop(true);
            }
            callbackOwner = nullptr;
        }
    }

    bool readOutput(int index) {
        auto fd = process.pipes[index].value;
        std::array<char, chunkSize> buffer;
        while (!cancel) {
#ifdef _WIN32
            DWORD n = 0;
            if (!::ReadFile(fd, buffer.data(), static_cast<DWORD>(buffer.size()), &n, nullptr)) {
                return ::GetLastError() == ERROR_BROKEN_PIPE;
            }
#else
            const auto n = ::read(fd, buffer.data(), buffer.size());
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    return false;
                }
                pollfd event{fd, POLLIN, 0};
                if (::poll(&event, 1, 25) < 0 && errno != EINTR) {
                    return false;
                }
                continue;
            }
#endif
            if (n == 0) {
                return true;
            }
            // Count readers waiting for the serialized callback as well as the
            // one invoking it. User code must run without the state mutex.
            std::unique_lock lock(mutex);
            if (cancel) {
                return false;
            }
            ++delivering;
            lock.unlock();
            invoke(output[index - 1], std::string_view(buffer.data(), static_cast<std::size_t>(n)));
            lock.lock();
            --delivering;
            if (reaped) {
                lastOutput = Clock::now();
                changed.notify_all();
            }
        }
        return false; // Cancelled before EOF.
    }

    bool writeInput() {
#ifndef _WIN32
        // A broken stdin should only affect this dedicated writer.
        sigset_t signals;
        ::sigemptyset(&signals);
        ::sigaddset(&signals, SIGPIPE);
        if (::pthread_sigmask(SIG_BLOCK, &signals, nullptr) != 0) {
            return false;
        }
#endif
        auto fd = process.pipes[0].value;
        for (;;) {
            std::unique_lock lock(mutex);
            changed.wait(lock, [&] { return !queue.empty() || inputClosed || reaped; });
            if (reaped || queue.empty()) {
                return true;
            }
            auto frame = std::move(queue.front());
            queue.pop_front();
            lock.unlock();
            std::string_view bytes(frame);
            while (!bytes.empty()) {
                if (reaped) {
                    return true;
                }
                const auto count = std::min(bytes.size(), chunkSize);
#ifdef _WIN32
                DWORD n = 0;
                if (!::WriteFile(fd, bytes.data(), static_cast<DWORD>(count), &n, nullptr)) {
                    const auto code = ::GetLastError();
                    return code == ERROR_BROKEN_PIPE || code == ERROR_NO_DATA ||
                           (code == ERROR_OPERATION_ABORTED && reaped);
                }
                if (!n) {
                    return false;
                }
#else
                const auto n = ::write(fd, bytes.data(), count);
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    pollfd event{fd, POLLOUT, 0};
                    if (::poll(&event, 1, 25) < 0 && errno != EINTR) {
                        return false;
                    }
                    continue;
                }
                if (n <= 0) {
                    return n < 0 && errno == EPIPE;
                }
#endif
                bytes.remove_prefix(static_cast<std::size_t>(n));
            }
            lock.lock();
            queued -= frame.size();
            changed.notify_all();
        }
    }

    void worker(int index) {
        std::unique_lock lock(mutex);
        bool ready = !abandoned;
#ifdef _WIN32
        ready = ready &&
                ::DuplicateHandle(::GetCurrentProcess(), ::GetCurrentThread(), ::GetCurrentProcess(),
                                  &ioThreads[index].value, 0, FALSE, DUPLICATE_SAME_ACCESS);
#endif
        lock.unlock();
        const bool ok = ready && (index ? readOutput(index) : writeInput());
        process.pipes[index].reset();
        lock.lock();
#ifdef _WIN32
        ioThreads[index].reset();
#endif
        if (index == 0) {
            inputClosed = true;
            inputFailed = !ok;
            queue.clear();
            queued = 0;
        }
        if (!ready || (index != 0 && !ok)) {
            ioFailed = true;
        }
        if (!reaped && (ioFailed || (index == 1 && terminateOnStdoutClose))) {
            process.signal(true);
        }
        --active;
        changed.notify_all();
    }

    void supervise() {
        int code = -1;
        std::unique_lock lock(mutex);
        // Only the supervisor reaps. Holding the mutex across wait and signal
        // prevents a late termination request from targeting a recycled PID.
        while (!process.wait(code, false)) {
            if (Clock::now() >= forceAt) {
                process.signal(true);
                forceAt = Clock::time_point::max();
            }
            changed.wait_for(lock, 10ms);
        }
        reaped = true;
        inputClosed = true;
        changed.notify_all();
        // A descendant may keep a pipe open. Allow a full idle interval after
        // exit and after each delivery, even when callbacks take longer.
        lastOutput = Clock::now();
        while (active) {
            if (delivering) {
                changed.wait(lock);
                continue;
            }
            const auto deadline = lastOutput + drainIdleTimeout;
            if (!abandoned && Clock::now() < deadline) {
                changed.wait_until(lock, deadline);
                continue;
            }
            cancel = true;
#ifdef _WIN32
            // Repeat cancellation across synchronous I/O entry races.
            for (auto& thread : ioThreads) {
                if (thread.value) {
                    ::CancelSynchronousIo(thread.value);
                }
            }
#endif
            changed.wait_for(lock, 5ms);
        }
        lock.unlock();
        for (auto& thread : workers) {
            thread.join();
        }
        invoke(exit, ioFailed ? -1 : code);
        // Release captures even if the application retains the finished
        // process. A capture may itself own the last reference to the caller.
        callbackOwner = this;
        output[0] = {};
        output[1] = {};
        exit = {};
        callbackOwner = nullptr;
        lock.lock();
        completed = true;
        changed.notify_all();
    }
};

ChildProcess::~ChildProcess() {
    reset();
}

ChildProcess::ChildProcess(ChildProcess&& other) noexcept = default;

ChildProcess& ChildProcess::operator=(ChildProcess&& other) noexcept {
    if (this != &other) {
        reset();
        impl_ = std::move(other.impl_);
        supervisor_ = std::move(other.supervisor_);
    }
    return *this;
}

void ChildProcess::cancelAsync() noexcept {
    reset(false);
}

void ChildProcess::reset(bool wait) noexcept {
    if (!impl_) {
        return;
    }
    impl_->abandoned = true;
    impl_->stop(true);
    if (supervisor_.joinable()) {
        if (!wait || callbackOwner == impl_.get()) {
            // The supervisor owns the state until all callbacks have returned.
            supervisor_.detach();
        } else {
            supervisor_.join();
        }
    }
    impl_.reset();
}

bool ChildProcess::start(const ChildProcessOptions& opts, OutputCallback on_stdout,
                         OutputCallback on_stderr, ExitCallback on_exit, std::string* error) {
    if (isRunning()) {
        if (error) {
            *error = "Process already running";
        }
        return false;
    }
    // Let a completed generation finish delivering queued output and exit
    // before reusing the object. A callback may also initiate the restart.
    if (supervisor_.joinable() && callbackOwner != impl_.get()) {
        supervisor_.join();
    }
    reset();
    try {
        validateOptions(opts);
        auto state = std::make_shared<Impl>();
        state->terminateOnStdoutClose = opts.terminate_on_stdout_close;
        state->output[0] = std::move(on_stdout);
        state->output[1] = std::move(on_stderr);
        state->exit = std::move(on_exit);
        std::unique_lock lock(state->mutex);
        state->process.launch(opts);
        try {
            for (int i = 0; i < 3; ++i) {
                state->workers[i] = std::thread([state, i] { state->worker(i); });
                ++state->active;
            }
            supervisor_ = std::thread([state] { state->supervise(); });
            impl_ = state;
        } catch (...) {
            state->abandoned = true;
            state->process.signal(true);
            int ignored = 0;
            state->process.wait(ignored, true);
            state->reaped = true;
            lock.unlock();
            for (auto& thread : state->workers) {
                if (thread.joinable()) {
                    thread.join();
                }
            }
            throw;
        }
        return true;
    } catch (const std::exception& e) {
        if (error) {
            *error = e.what();
        }
        return false;
    }
}

bool ChildProcess::writeStdin(std::string_view bytes) {
    if (!impl_) {
        return false;
    }
    std::lock_guard lock(impl_->mutex);
    if (impl_->inputClosed || bytes.size() > maxQueued - impl_->queued) {
        return false;
    }
    if (!bytes.empty()) {
        impl_->queue.emplace_back(bytes);
        impl_->queued += bytes.size();
        impl_->changed.notify_all();
    }
    return true;
}

void ChildProcess::closeStdin() noexcept {
    if (impl_) {
        std::lock_guard lock(impl_->mutex);
        impl_->inputClosed = true;
        impl_->changed.notify_all();
    }
}

void ChildProcess::terminateGraceful(int timeout_ms) noexcept {
    if (auto state = impl_) {
        state->stop(timeout_ms <= 0, timeout_ms);
        if (callbackOwner != state.get()) {
            std::unique_lock lock(state->mutex);
            state->changed.wait(lock, [&] { return state->completed; });
        }
    }
}

void ChildProcess::killNow() noexcept {
    terminateGraceful(0);
}

bool ChildProcess::isRunning() const noexcept {
    return impl_ && !impl_->reaped;
}

int64_t ChildProcess::pid() const noexcept {
    return isRunning() ? static_cast<int64_t>(impl_->process.id) : -1;
}

bool ChildProcess::runAndCapture(const ChildProcessOptions& opts, std::string_view stdin_data,
                                 std::size_t max_stdout, std::size_t max_stderr,
                                 std::chrono::milliseconds timeout, ChildProcessResult* out_result) {
    if (!out_result) {
        return false;
    }
    auto& result = *out_result;
    result = {};
    auto capture = [](std::string& dest, std::size_t limit, bool& truncated) {
        return [&dest, limit, &truncated](std::string_view chunk) {
            const auto count = std::min(limit - dest.size(), chunk.size());
            dest.append(chunk.substr(0, count));
            truncated |= count < chunk.size();
        };
    };
    const auto now = Clock::now();
    const auto maxWait =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::time_point::max() - now);
    const auto deadline = now + std::clamp(timeout, 0ms, maxWait);
    ChildProcess child;
    if (!child.start(
            opts, capture(result.stdout_data, max_stdout, result.stdout_truncated),
            capture(result.stderr_data, max_stderr, result.stderr_truncated),
            [&](int code) { result.exit_code = code; }, &result.error)) {
        return false;
    }
    auto& state = *child.impl_;
    std::unique_lock lock(state.mutex);
    while (!stdin_data.empty() && !state.inputClosed && Clock::now() < deadline) {
        const auto size = std::min(stdin_data.size(), chunkSize);
        if (!state.changed.wait_until(
                lock, deadline,
                [&] { return state.inputClosed || state.queued <= (1U << 20) - size; }) ||
            state.inputClosed) {
            break;
        }
        state.queue.emplace_back(stdin_data.substr(0, size));
        state.queued += size;
        stdin_data.remove_prefix(size);
        state.changed.notify_all();
    }
    state.inputClosed = true;
    state.changed.notify_all();
    if (!state.changed.wait_until(lock, deadline, [&] { return state.completed; })) {
        state.abandoned = true;
        lock.unlock();
        child.killNow();
        result.timed_out = true;
        result.error = "Child process timed out";
        return false;
    }
    // A child may finish without consuming all queued or pending input.
    if (state.inputFailed || state.ioFailed || state.abandoned) {
        result.error = "Child process I/O failed";
        return false;
    }
    return true;
}

} // namespace spamsheriff::net
