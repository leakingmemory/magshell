// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "ChildProcess.h"

#include <cstdlib>
#include <mutex>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <condition_variable>
#include <deque>
#include <thread>
#else
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

extern char** environ;
#endif

namespace magshell {

#ifdef _WIN32

// ======================================================================== Windows

namespace {

std::wstring widen(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), w.data(), n);
    return w;
}

std::string narrow(const std::wstring& w) {
    if (w.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<std::size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

std::string lastError(const char* what) {
    const DWORD code = GetLastError();
    wchar_t* msg = nullptr;
    FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                   nullptr, code, 0, reinterpret_cast<wchar_t*>(&msg), 0, nullptr);
    std::string text = msg ? narrow(msg) : "error " + std::to_string(code);
    if (msg) LocalFree(msg);
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r' || text.back() == ' ')) text.pop_back();
    return std::string(what) + ": " + text;
}

// One argument quoted so that CommandLineToArgvW / the C runtime give it back
// unchanged (backslashes are literal unless they precede a quote).
std::wstring quoteArgument(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos) return arg;
    std::wstring out = L"\"";
    for (auto it = arg.begin();; ++it) {
        std::size_t backslashes = 0;
        while (it != arg.end() && *it == L'\\') ++it, ++backslashes;
        if (it == arg.end()) {
            out.append(backslashes * 2, L'\\');
            break;
        }
        if (*it == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(backslashes, L'\\');
            out.push_back(*it);
        }
    }
    out.push_back(L'"');
    return out;
}

// All children go into one job that is killed when magshell exits, however it exits.
HANDLE childJob() {
    static HANDLE job = [] {
        HANDLE j = CreateJobObjectW(nullptr, nullptr);
        if (j) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(j, JobObjectExtendedLimitInformation, &info, sizeof info);
        }
        return j;
    }();
    return job;
}

}  // namespace

struct ChildProcess::Impl {
    PROCESS_INFORMATION pi{};
    bool started = false;
    std::mutex writeMutex;
    HANDLE stdinWrite = nullptr;

    std::mutex mutex;  // guards queue and open counts
    std::condition_variable cv;
    std::deque<Output> queue;
    int openStreams = 0;
    std::thread readers[2];
    bool waited = false;
    DWORD exitCode = 0;

    void startReader(int index, HANDLE h, Stream stream) {
        ++openStreams;
        readers[index] = std::thread([this, h, stream] {
            char buf[65536];
            for (;;) {
                DWORD n = 0;
                if (!ReadFile(h, buf, sizeof buf, &n, nullptr) || n == 0) break;
                std::lock_guard lock(mutex);
                queue.push_back({stream, std::string(buf, n)});
                cv.notify_all();
            }
            CloseHandle(h);
            std::lock_guard lock(mutex);
            queue.push_back({stream, {}});
            cv.notify_all();
        });
    }
};

ChildProcess::ChildProcess() : impl_(std::make_unique<Impl>()) {}

ChildProcess::~ChildProcess() {
    if (impl_->started && !impl_->waited) {
        kill();
        wait();
    }
    closeStdin();
    for (auto& t : impl_->readers)
        if (t.joinable()) t.join();
}

bool ChildProcess::start(const Options& options, std::string* error) {
    auto fail = [&](std::string msg) {
        if (error) *error = std::move(msg);
        return false;
    };
    if (options.argv.empty()) return fail("no command");

    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr, errRead = nullptr,
           errWrite = nullptr;
    auto closeAll = [&] {
        for (HANDLE h : {inRead, inWrite, outRead, outWrite, errRead, errWrite})
            if (h) CloseHandle(h);
    };
    if (options.stdinFromNull) {
        inRead = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);
    } else if (!CreatePipe(&inRead, &inWrite, &sa, 0)) {
        return fail(lastError("pipe"));
    }
    if (!CreatePipe(&outRead, &outWrite, &sa, 0) ||
        (!options.mergeStderr && !CreatePipe(&errRead, &errWrite, &sa, 0))) {
        const std::string err = lastError("pipe");
        closeAll();
        return fail(err);
    }
    // Our ends must not be inherited.
    for (HANDLE h : {inWrite, outRead, errRead})
        if (h) SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0);

    // Only the child's three ends are inherited, so concurrent spawns don't
    // leak each other's pipes (which would keep them from reaching EOF).
    HANDLE inherit[3] = {inRead, outWrite, options.mergeStderr ? outWrite : errWrite};
    const DWORD inheritCount = options.mergeStderr ? 2 : 3;
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    std::vector<char> attrBuf(attrSize);
    auto* attrs = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
    InitializeProcThreadAttributeList(attrs, 1, 0, &attrSize);
    UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit, inheritCount * sizeof(HANDLE),
                              nullptr, nullptr);

    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = inRead;
    si.StartupInfo.hStdOutput = outWrite;
    si.StartupInfo.hStdError = options.mergeStderr ? outWrite : errWrite;
    si.lpAttributeList = attrs;

    std::wstring commandLine;
    for (const auto& a : options.argv) {
        if (!commandLine.empty()) commandLine += L' ';
        commandLine += quoteArgument(widen(a));
    }

    // Our environment with the overrides, as a double-NUL-terminated block.
    std::map<std::wstring, std::wstring> env;
    if (wchar_t* block = GetEnvironmentStringsW()) {
        for (const wchar_t* p = block; *p; p += wcslen(p) + 1) {
            const std::wstring entry = p;
            const auto eq = entry.find(L'=', 1);  // "=C:=C:\..." entries start with '='
            if (eq != std::wstring::npos) env[entry.substr(0, eq)] = entry.substr(eq + 1);
        }
        FreeEnvironmentStringsW(block);
    }
    for (const auto& [k, v] : options.env) env[widen(k)] = widen(v);
    std::wstring envBlock;
    for (const auto& [k, v] : env) envBlock += k + L"=" + v + L'\0';
    envBlock += L'\0';

    const BOOL ok = CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, TRUE,
                                   CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                                   envBlock.data(), nullptr, &si.StartupInfo, &impl_->pi);
    const std::string spawnError = ok ? std::string() : lastError(("cannot run " + options.argv[0]).c_str());
    DeleteProcThreadAttributeList(attrs);
    // The child's ends belong to the child now.
    for (HANDLE h : {inRead, outWrite, errWrite})
        if (h) CloseHandle(h);
    if (!ok) {
        for (HANDLE h : {inWrite, outRead, errRead})
            if (h) CloseHandle(h);
        return fail(spawnError);
    }
    if (HANDLE job = childJob()) AssignProcessToJobObject(job, impl_->pi.hProcess);
    impl_->started = true;
    impl_->stdinWrite = inWrite;
    impl_->startReader(0, outRead, Stream::Out);
    if (errRead) impl_->startReader(1, errRead, Stream::Err);
    return true;
}

bool ChildProcess::write(const std::string& data) {
    std::lock_guard lock(impl_->writeMutex);
    if (!impl_->stdinWrite) return false;
    std::size_t done = 0;
    while (done < data.size()) {
        DWORD n = 0;
        if (!WriteFile(impl_->stdinWrite, data.data() + done, static_cast<DWORD>(data.size() - done), &n, nullptr))
            return false;
        done += n;
    }
    return true;
}

void ChildProcess::closeStdin() {
    std::lock_guard lock(impl_->writeMutex);
    if (impl_->stdinWrite) CloseHandle(impl_->stdinWrite);
    impl_->stdinWrite = nullptr;
}

std::vector<ChildProcess::Output> ChildProcess::read(std::chrono::milliseconds timeout) {
    std::unique_lock lock(impl_->mutex);
    impl_->cv.wait_for(lock, timeout, [&] { return !impl_->queue.empty(); });
    std::vector<Output> out(impl_->queue.begin(), impl_->queue.end());
    impl_->queue.clear();
    for (const auto& o : out)
        if (o.data.empty()) --impl_->openStreams;
    return out;
}

bool ChildProcess::outputOpen() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->openStreams > 0 || !impl_->queue.empty();
}

void ChildProcess::terminate() { kill(); }

void ChildProcess::kill() {
    if (impl_->started && !impl_->waited) TerminateProcess(impl_->pi.hProcess, 1);
}

int ChildProcess::wait() {
    if (!impl_->started || impl_->waited) return static_cast<int>(impl_->exitCode);
    WaitForSingleObject(impl_->pi.hProcess, INFINITE);
    GetExitCodeProcess(impl_->pi.hProcess, &impl_->exitCode);
    CloseHandle(impl_->pi.hProcess);
    CloseHandle(impl_->pi.hThread);
    impl_->waited = true;
    return static_cast<int>(impl_->exitCode);
}

bool ChildProcess::running() const {
    return impl_->started && !impl_->waited && WaitForSingleObject(impl_->pi.hProcess, 0) == WAIT_TIMEOUT;
}

std::string ChildProcess::describeExit(int status) {
    return status == 255 ? "ssh error (exit status 255)" : "exit status " + std::to_string(status);
}

std::string selfExecutablePath() {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return {};
        if (n < buf.size()) return narrow(buf.substr(0, n));
        buf.resize(buf.size() * 2);
    }
}

void setEnvironmentVariable(const std::string& name, const std::string& value) {
    _wputenv_s(widen(name).c_str(), widen(value).c_str());
}

void unsetEnvironmentVariable(const std::string& name) { _wputenv_s(widen(name).c_str(), L""); }

std::string homeDirectory() {
    if (const char* h = std::getenv("HOME"); h && *h) return h;
    if (const char* p = std::getenv("USERPROFILE"); p && *p) return p;
    return {};
}

std::string executableName(const std::string& base) { return base + ".exe"; }

#else

// ======================================================================== POSIX

struct ChildProcess::Impl {
    pid_t pid = -1;
    bool waited = false;
    int status = 0;
    std::mutex writeMutex;
    int stdinFd = -1;
    int outFd = -1;
    int errFd = -1;
};

ChildProcess::ChildProcess() : impl_(std::make_unique<Impl>()) {}

ChildProcess::~ChildProcess() {
    if (impl_->pid > 0 && !impl_->waited) {
        kill();
        wait();
    }
    closeStdin();
    for (int fd : {impl_->outFd, impl_->errFd})
        if (fd >= 0) close(fd);
}

bool ChildProcess::start(const Options& options, std::string* error) {
    auto fail = [&](std::string msg) {
        if (error) *error = std::move(msg);
        return false;
    };
    if (options.argv.empty()) return fail("no command");
    static std::once_flag sigpipeOnce;
    std::call_once(sigpipeOnce, [] { std::signal(SIGPIPE, SIG_IGN); });

    int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1};
    auto closeAll = [&] {
        for (int fd : {in[0], in[1], out[0], out[1], err[0], err[1]})
            if (fd >= 0) close(fd);
    };
    if (options.stdinFromNull) {
        in[0] = open("/dev/null", O_RDONLY | O_CLOEXEC);
    } else if (pipe2(in, O_CLOEXEC) != 0) {
        return fail(std::string("pipe: ") + std::strerror(errno));
    }
    if (pipe2(out, O_CLOEXEC) != 0 || (!options.mergeStderr && pipe2(err, O_CLOEXEC) != 0)) {
        const std::string e = std::string("pipe: ") + std::strerror(errno);
        closeAll();
        return fail(e);
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_adddup2(&actions, in[0], STDIN_FILENO);
    posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, options.mergeStderr ? out[1] : err[1], STDERR_FILENO);

    std::vector<std::string> argv = options.argv;
    std::vector<char*> args;
    for (auto& a : argv) args.push_back(a.data());
    args.push_back(nullptr);

    std::vector<std::string> envStrings;
    for (char** e = environ; *e; ++e) {
        const std::string entry = *e;
        if (!options.env.count(entry.substr(0, entry.find('=')))) envStrings.push_back(entry);
    }
    for (const auto& [k, v] : options.env) envStrings.push_back(k + "=" + v);
    std::vector<char*> envp;
    for (auto& e : envStrings) envp.push_back(e.data());
    envp.push_back(nullptr);

    // Its own process group, so stopping it also stops what it started (a
    // local bootstrap's su, say) rather than leaving that holding our pipes.
    posix_spawnattr_t attrs;
    posix_spawnattr_init(&attrs);
    posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attrs, 0);

    pid_t pid = -1;
    const int rc = posix_spawnp(&pid, args[0], &actions, &attrs, args.data(), envp.data());
    posix_spawnattr_destroy(&attrs);
    posix_spawn_file_actions_destroy(&actions);
    // The child's ends belong to the child now.
    for (int fd : {in[0], out[1], err[1]})
        if (fd >= 0) close(fd);
    if (rc != 0) {
        for (int fd : {in[1], out[0], err[0]})
            if (fd >= 0) close(fd);
        return fail("cannot run " + options.argv[0] + ": " + std::strerror(rc));
    }
    impl_->pid = pid;
    impl_->stdinFd = in[1];
    impl_->outFd = out[0];
    impl_->errFd = err[0];
    return true;
}

bool ChildProcess::write(const std::string& data) {
    std::lock_guard lock(impl_->writeMutex);
    if (impl_->stdinFd < 0) return false;
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(impl_->stdinFd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;  // EPIPE: the child is gone
        }
        off += static_cast<std::size_t>(n);
    }
    return true;
}

void ChildProcess::closeStdin() {
    std::lock_guard lock(impl_->writeMutex);
    if (impl_->stdinFd >= 0) close(impl_->stdinFd);
    impl_->stdinFd = -1;
}

std::vector<ChildProcess::Output> ChildProcess::read(std::chrono::milliseconds timeout) {
    std::vector<Output> out;
    pollfd fds[2];
    Stream streams[2];
    int* owners[2];
    nfds_t count = 0;
    for (auto [fd, stream] : {std::pair{&impl_->outFd, Stream::Out}, std::pair{&impl_->errFd, Stream::Err}}) {
        if (*fd < 0) continue;
        fds[count] = {*fd, POLLIN, 0};
        streams[count] = stream;
        owners[count] = fd;
        ++count;
    }
    if (count == 0) return out;
    const int r = poll(fds, count, static_cast<int>(timeout.count()));
    if (r <= 0) return out;
    char buf[65536];
    for (nfds_t i = 0; i < count; ++i) {
        if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
        const ssize_t n = ::read(fds[i].fd, buf, sizeof buf);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) {
            close(*owners[i]);
            *owners[i] = -1;
            out.push_back({streams[i], {}});
        } else {
            out.push_back({streams[i], std::string(buf, static_cast<std::size_t>(n))});
        }
    }
    return out;
}

bool ChildProcess::outputOpen() const { return impl_->outFd >= 0 || impl_->errFd >= 0; }

void ChildProcess::terminate() {
    if (impl_->pid > 0 && !impl_->waited && ::kill(-impl_->pid, SIGTERM) != 0) ::kill(impl_->pid, SIGTERM);
}

void ChildProcess::kill() {
    if (impl_->pid > 0 && !impl_->waited && ::kill(-impl_->pid, SIGKILL) != 0) ::kill(impl_->pid, SIGKILL);
}

int ChildProcess::wait() {
    if (impl_->pid <= 0 || impl_->waited) return impl_->status;
    while (waitpid(impl_->pid, &impl_->status, 0) < 0 && errno == EINTR) {
    }
    impl_->waited = true;
    return impl_->status;
}

bool ChildProcess::running() const { return impl_->pid > 0 && !impl_->waited; }

std::string ChildProcess::describeExit(int status) {
    if (WIFEXITED(status)) {
        const int code = WEXITSTATUS(status);
        return code == 255 ? "ssh error (exit status 255)" : "exit status " + std::to_string(code);
    }
    if (WIFSIGNALED(status)) return "killed by signal " + std::to_string(WTERMSIG(status));
    return "status " + std::to_string(status);
}

std::string selfExecutablePath() {
    char buf[4096];
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string();
}

void setEnvironmentVariable(const std::string& name, const std::string& value) {
    setenv(name.c_str(), value.c_str(), 1);
}

void unsetEnvironmentVariable(const std::string& name) { unsetenv(name.c_str()); }

std::string homeDirectory() {
    const char* h = std::getenv("HOME");
    return h ? h : "";
}

std::string executableName(const std::string& base) { return base; }

#endif

bool inFlatpak() {
#ifdef _WIN32
    return false;
#else
    static const bool flatpak = access("/.flatpak-info", F_OK) == 0;
    return flatpak;
#endif
}

std::string hostSystemPath(const std::string& path) {
    // Flatpak shows the host's /etc (with --filesystem=host-etc) under /run/host.
    if (!inFlatpak() || path.rfind("/etc/", 0) != 0) return path;
    return "/run/host" + path;
}

}  // namespace magshell
