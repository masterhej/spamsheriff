#ifdef _WIN32
#include <windows.h>

#include <string>
#include <string_view>

namespace {

// Quote each argument for the Windows CRT, including trailing backslashes.
std::wstring quote(std::wstring_view arg) {
    std::wstring result(1, L'"');
    std::size_t slashes = 0;
    for (const wchar_t ch : arg) {
        if (ch == L'\\') {
            ++slashes;
            continue;
        }
        result.append(ch == L'"' ? 2 * slashes + 1 : slashes, L'\\');
        result += ch;
        slashes = 0;
    }
    result.append(2 * slashes, L'\\');
    return result + L'"';
}

} // namespace

int wmain(int argc, wchar_t** argv) {
    auto command = quote(L"" SPAMSHERIFF_PYTHON_EXE) + L" -u " + quote(L"" SPAMSHERIFF_MOCK_SCRIPT);
    for (int i = 1; i < argc; ++i) command += L" " + quote(argv[i]);

    const HANDLE job = ::CreateJobObjectW(nullptr, nullptr);
    if (!job) return 127;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = ::GetStdHandle(STD_INPUT_HANDLE);
    startup.hStdOutput = ::GetStdHandle(STD_OUTPUT_HANDLE);
    startup.hStdError = ::GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION child{};
    DWORD status = 127;
    if (::SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) &&
        ::CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE,
                         CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child)) {
        // Do not let Python start before it is covered by kill-on-close.
        if (!::AssignProcessToJobObject(job, child.hProcess) ||
            ::ResumeThread(child.hThread) == static_cast<DWORD>(-1)) {
            ::TerminateProcess(child.hProcess, 127);
        } else if (::WaitForSingleObject(child.hProcess, INFINITE) == WAIT_OBJECT_0) {
            ::GetExitCodeProcess(child.hProcess, &status);
        }
        ::CloseHandle(child.hThread);
        ::CloseHandle(child.hProcess);
    }
    ::CloseHandle(job);
    return static_cast<int>(status);
}
#else
#include <unistd.h>

#include <cstdio>
#include <vector>

int main(int argc, char** argv) {
    char python[] = SPAMSHERIFF_PYTHON_EXE;
    char unbuffered[] = "-u";
    char script[] = SPAMSHERIFF_MOCK_SCRIPT;
    std::vector<char*> command{python, unbuffered, script};
    for (int i = 1; i < argc; ++i) command.push_back(argv[i]);
    command.push_back(nullptr);
    ::execvp(python, command.data());
    std::perror("mock_whodis_launcher");
    return 127;
}
#endif
