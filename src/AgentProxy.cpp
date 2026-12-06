// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "AgentProxy.h"

#include "SshAgent.h"  // makePrivateDirectory

#ifndef _WIN32

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace magshell {

namespace {

constexpr unsigned char kSignRequest = 13;  // SSH2_AGENTC_SIGN_REQUEST
constexpr unsigned char kFailure = 5;       // SSH_AGENT_FAILURE
constexpr std::uint32_t kMaxMessage = 256 * 1024;  // OpenSSH's AGENT_MAX_LEN

bool readFully(int fd, char* buf, std::size_t n) {
    std::size_t got = 0;
    while (got < n) {
        const ssize_t k = read(fd, buf + got, n - got);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        got += static_cast<std::size_t>(k);
    }
    return true;
}

bool writeFully(int fd, const char* buf, std::size_t n) {
    std::size_t done = 0;
    while (done < n) {
        const ssize_t k = send(fd, buf + done, n - done, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        done += static_cast<std::size_t>(k);
    }
    return true;
}

// One length-prefixed agent message (with its 4-byte length).
bool readMessage(int fd, std::string& msg) {
    char header[4];
    if (!readFully(fd, header, 4)) return false;
    const std::uint32_t len = (std::uint32_t(std::uint8_t(header[0])) << 24) |
                              (std::uint32_t(std::uint8_t(header[1])) << 16) |
                              (std::uint32_t(std::uint8_t(header[2])) << 8) | std::uint8_t(header[3]);
    if (len == 0 || len > kMaxMessage) return false;
    msg.assign(header, 4);
    msg.resize(4 + len);
    return readFully(fd, msg.data() + 4, len);
}

int connectUnix(const std::string& path) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.empty() || path.size() >= sizeof addr.sun_path) return -1;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

}  // namespace

AgentProxy::~AgentProxy() { stop(); }

bool AgentProxy::start(const std::string& baseDir, const std::string& upstream, std::string* error) {
    auto fail = [&](std::string msg) {
        if (error) *error = std::move(msg);
        stop();
        return false;
    };
    stop();
    stopping_ = false;
    setUpstream(upstream);

    std::string dirError;
    dir_ = makePrivateDirectory(baseDir, "magshell-proxy-", &dirError);  // 0700
    if (dir_.empty()) return fail(dirError);
    socket_ = dir_ + "/agent.sock";

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_.size() >= sizeof addr.sun_path) return fail("socket path too long: " + socket_);
    std::memcpy(addr.sun_path, socket_.c_str(), socket_.size() + 1);
    listenFd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd_ < 0) return fail(std::string("socket: ") + std::strerror(errno));
    if (bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(listenFd_, 64) != 0)
        return fail(socket_ + ": " + std::strerror(errno));
    running_ = true;
    acceptThread_ = std::thread(&AgentProxy::acceptLoop, this);
    return true;
}

void AgentProxy::stop() {
    stopping_ = true;
    if (listenFd_ >= 0) shutdown(listenFd_, SHUT_RDWR);
    if (acceptThread_.joinable()) acceptThread_.join();
    if (listenFd_ >= 0) close(listenFd_);
    listenFd_ = -1;
    running_ = false;

    // Unblock the client threads, then wait for them.
    std::map<std::uint64_t, std::thread> clients;
    {
        std::lock_guard lock(clientsMutex_);
        for (auto& [id, fds] : clientFds_)
            for (const auto fd : fds) shutdown(static_cast<int>(fd), SHUT_RDWR);
        clients.swap(clients_);
        finished_.clear();
    }
    for (auto& [id, t] : clients)
        if (t.joinable()) t.join();

    if (!socket_.empty()) unlink(socket_.c_str());
    if (!dir_.empty()) rmdir(dir_.c_str());
    socket_.clear();
    dir_.clear();
}

void AgentProxy::setUpstream(const std::string& upstream) {
    std::lock_guard lock(upstreamMutex_);
    upstream_ = upstream;
}

std::string AgentProxy::upstream() const {
    std::lock_guard lock(upstreamMutex_);
    return upstream_;
}

void AgentProxy::reapFinished() {
    std::vector<std::thread> done;
    {
        std::lock_guard lock(clientsMutex_);
        for (const auto id : finished_) {
            if (auto it = clients_.find(id); it != clients_.end()) {
                done.push_back(std::move(it->second));
                clients_.erase(it);
            }
        }
        finished_.clear();
    }
    for (auto& t : done)
        if (t.joinable()) t.join();
}

void AgentProxy::acceptLoop() {
    while (!stopping_) {
        pollfd p{listenFd_, POLLIN, 0};
        const int r = poll(&p, 1, 500);
        reapFinished();
        if (r <= 0) continue;
        const int client = accept4(listenFd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client < 0) {
            if (stopping_) break;
            continue;
        }
        std::lock_guard lock(clientsMutex_);
        if (stopping_) {
            close(client);
            break;
        }
        const std::uint64_t id = nextClient_++;
        clientFds_[id] = {client};
        clients_[id] = std::thread(&AgentProxy::serve, this, static_cast<std::intptr_t>(client), id);
    }
}

void AgentProxy::serve(std::intptr_t clientHandle, std::uint64_t id) {
    const int client = static_cast<int>(clientHandle);
    const int up = connectUnix(upstream());
    if (up >= 0) {
        std::lock_guard lock(clientsMutex_);
        clientFds_[id].push_back(up);
    }
    std::string request, reply;
    while (!stopping_ && readMessage(client, request)) {
        bool ok = false;
        if (up >= 0) {
            const bool sign = static_cast<unsigned char>(request[4]) == kSignRequest;
            std::unique_lock<std::mutex> signLock(signMutex_, std::defer_lock);
            if (sign) signLock.lock();  // one signature at a time, across all clients
            ok = writeFully(up, request.data(), request.size()) && readMessage(up, reply);
        }
        if (!ok) {
            // No agent behind us (or it went away): answer the way an agent refuses.
            const char failure[] = {0, 0, 0, 1, static_cast<char>(kFailure)};
            if (!writeFully(client, failure, sizeof failure)) break;
            if (up >= 0) break;  // the upstream connection is broken; let the client reconnect
            continue;
        }
        if (!writeFully(client, reply.data(), reply.size())) break;
    }
    {
        // Forget the descriptors before closing them, so stop() can't shut
        // down a number that has been reused meanwhile.
        std::lock_guard lock(clientsMutex_);
        clientFds_.erase(id);
        finished_.push_back(id);
    }
    if (up >= 0) close(up);
    close(client);
}

}  // namespace magshell

#else  // _WIN32

// ======================================================================== Windows
//
// Named pipes: the proxy is \\.\pipe\magshell-agent-<pid>-<random>, open to
// this user (and SYSTEM) only, local clients only; the upstream is normally
// the OpenSSH agent service's \\.\pipe\openssh-ssh-agent. All pipe I/O is
// overlapped and also waits on stopEvent_, so stop() never hangs.

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sddl.h>

#include <cstdint>
#include <random>

namespace magshell {

namespace {

constexpr unsigned char kSignRequest = 13;         // SSH2_AGENTC_SIGN_REQUEST
constexpr unsigned char kFailure = 5;              // SSH_AGENT_FAILURE
constexpr std::uint32_t kMaxMessage = 256 * 1024;  // OpenSSH's AGENT_MAX_LEN
constexpr DWORD kPipeBuffer = 64 * 1024;

std::wstring widen(const std::string& s) {
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(static_cast<std::size_t>(n > 0 ? n - 1 : 0), L'\0');
    if (n > 1) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

// One overlapped read or write of exactly n bytes; false on error, EOF or stop.
bool pipeIo(HANDLE h, bool write, char* buf, std::size_t n, HANDLE stopEvent) {
    std::size_t done = 0;
    HANDLE ioEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEvent) return false;
    bool ok = true;
    while (ok && done < n) {
        OVERLAPPED ov{};
        ov.hEvent = ioEvent;
        ResetEvent(ioEvent);
        DWORD k = 0;
        const DWORD want = static_cast<DWORD>(n - done);
        BOOL r = write ? WriteFile(h, buf + done, want, &k, &ov) : ReadFile(h, buf + done, want, &k, &ov);
        if (!r && GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = {ioEvent, stopEvent};
            if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0) {
                CancelIoEx(h, &ov);
                GetOverlappedResult(h, &ov, &k, TRUE);
                ok = false;
                break;
            }
            r = GetOverlappedResult(h, &ov, &k, FALSE);
        }
        if (!r || k == 0) ok = false;
        done += k;
    }
    CloseHandle(ioEvent);
    return ok;
}

bool readMessage(HANDLE h, std::string& msg, HANDLE stopEvent) {
    char header[4];
    if (!pipeIo(h, false, header, 4, stopEvent)) return false;
    const std::uint32_t len = (std::uint32_t(std::uint8_t(header[0])) << 24) |
                              (std::uint32_t(std::uint8_t(header[1])) << 16) |
                              (std::uint32_t(std::uint8_t(header[2])) << 8) | std::uint8_t(header[3]);
    if (len == 0 || len > kMaxMessage) return false;
    msg.assign(header, 4);
    msg.resize(4 + len);
    return pipeIo(h, false, msg.data() + 4, len, stopEvent);
}

// A new instance of the proxy's pipe, for this user only.
HANDLE createInstance(const std::wstring& name, bool first) {
    // Owner and SYSTEM only; the default would let everyone read.
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)(A;;GA;;;SY)", SDDL_REVISION_1,
                                                              &sd, nullptr))
        return INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa{sizeof sa, sd, FALSE};
    const HANDLE h = CreateNamedPipeW(
        name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, PIPE_UNLIMITED_INSTANCES,
        kPipeBuffer, kPipeBuffer, 0, &sa);
    LocalFree(sd);
    return h;
}

}  // namespace

AgentProxy::~AgentProxy() { stop(); }

bool AgentProxy::start(const std::string&, const std::string& upstream, std::string* error) {
    stop();
    stopping_ = false;
    setUpstream(upstream);

    std::random_device rd;
    socket_ = "\\\\.\\pipe\\magshell-agent-" + std::to_string(GetCurrentProcessId()) + "-" +
              std::to_string(rd()) + std::to_string(rd());
    stopEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HANDLE first = createInstance(widen(socket_), true);
    if (!stopEvent_ || first == INVALID_HANDLE_VALUE) {
        if (error) *error = socket_ + ": cannot create the pipe (error " + std::to_string(GetLastError()) + ")";
        if (first != INVALID_HANDLE_VALUE) CloseHandle(first);
        if (stopEvent_) CloseHandle(static_cast<HANDLE>(stopEvent_));
        stopEvent_ = nullptr;
        socket_.clear();
        return false;
    }
    running_ = true;
    acceptThread_ = std::thread([this, first] {
        HANDLE instance = first;
        const std::wstring name = widen(socket_);
        HANDLE connected = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        while (!stopping_ && instance != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov{};
            ov.hEvent = connected;
            ResetEvent(connected);
            bool ready = ConnectNamedPipe(instance, &ov) != 0;
            if (!ready) {
                const DWORD err = GetLastError();
                if (err == ERROR_PIPE_CONNECTED) {
                    ready = true;
                } else if (err == ERROR_IO_PENDING) {
                    HANDLE waits[2] = {connected, static_cast<HANDLE>(stopEvent_)};
                    if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) == WAIT_OBJECT_0) {
                        DWORD unused = 0;
                        ready = GetOverlappedResult(instance, &ov, &unused, FALSE) != 0;
                    } else {
                        CancelIoEx(instance, &ov);
                        DWORD unused = 0;
                        GetOverlappedResult(instance, &ov, &unused, TRUE);
                    }
                }
            }
            reapFinished();
            if (stopping_ || !ready) {
                CloseHandle(instance);
                if (stopping_) break;
                instance = createInstance(name, false);
                continue;
            }
            {
                std::lock_guard lock(clientsMutex_);
                const std::uint64_t id = nextClient_++;
                clients_[id] =
                    std::thread(&AgentProxy::serve, this, reinterpret_cast<std::intptr_t>(instance), id);
            }
            instance = createInstance(name, false);  // the next client's
        }
        CloseHandle(connected);
    });
    return true;
}

void AgentProxy::stop() {
    stopping_ = true;
    if (stopEvent_) SetEvent(static_cast<HANDLE>(stopEvent_));
    if (acceptThread_.joinable()) acceptThread_.join();
    std::map<std::uint64_t, std::thread> clients;
    {
        std::lock_guard lock(clientsMutex_);
        clients.swap(clients_);
        finished_.clear();
    }
    for (auto& [id, t] : clients)
        if (t.joinable()) t.join();
    if (stopEvent_) CloseHandle(static_cast<HANDLE>(stopEvent_));
    stopEvent_ = nullptr;
    running_ = false;
    socket_.clear();
}

void AgentProxy::setUpstream(const std::string& upstream) {
    std::lock_guard lock(upstreamMutex_);
    upstream_ = upstream;
}

std::string AgentProxy::upstream() const {
    std::lock_guard lock(upstreamMutex_);
    return upstream_;
}

void AgentProxy::reapFinished() {
    std::vector<std::thread> done;
    {
        std::lock_guard lock(clientsMutex_);
        for (const auto id : finished_) {
            if (auto it = clients_.find(id); it != clients_.end()) {
                done.push_back(std::move(it->second));
                clients_.erase(it);
            }
        }
        finished_.clear();
    }
    for (auto& t : done)
        if (t.joinable()) t.join();
}

void AgentProxy::acceptLoop() {}  // the accept loop is the thread started in start()

void AgentProxy::serve(std::intptr_t clientHandle, std::uint64_t id) {
    const HANDLE client = reinterpret_cast<HANDLE>(clientHandle);
    const HANDLE stop = static_cast<HANDLE>(stopEvent_);
    const HANDLE up = CreateFileW(widen(upstream()).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                  FILE_FLAG_OVERLAPPED, nullptr);
    std::string request, reply;
    while (!stopping_ && readMessage(client, request, stop)) {
        bool ok = false;
        if (up != INVALID_HANDLE_VALUE) {
            const bool sign = static_cast<unsigned char>(request[4]) == kSignRequest;
            std::unique_lock<std::mutex> signLock(signMutex_, std::defer_lock);
            if (sign) signLock.lock();  // one signature at a time, across all clients
            ok = pipeIo(up, true, request.data(), request.size(), stop) && readMessage(up, reply, stop);
        }
        if (!ok) {
            // No agent behind us (or it went away): answer the way an agent refuses.
            char failure[] = {0, 0, 0, 1, static_cast<char>(kFailure)};
            if (!pipeIo(client, true, failure, sizeof failure, stop)) break;
            if (up != INVALID_HANDLE_VALUE) break;
            continue;
        }
        if (!pipeIo(client, true, reply.data(), reply.size(), stop)) break;
    }
    if (up != INVALID_HANDLE_VALUE) CloseHandle(up);
    // Let the client read our last reply; skipped when stopping, since this
    // blocks until the client has read everything.
    if (!stopping_) FlushFileBuffers(client);
    DisconnectNamedPipe(client);
    CloseHandle(client);
    std::lock_guard lock(clientsMutex_);
    finished_.push_back(id);
}

}  // namespace magshell

#endif  // _WIN32
