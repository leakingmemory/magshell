// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "SshAgent.h"

#include "AuthorizedKeys.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>

#include "ChildProcess.h"  // platform helpers

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <csignal>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
extern char** environ;
#endif

namespace magshell {

namespace {

constexpr unsigned char kRequestIdentities = 11;  // SSH_AGENTC_REQUEST_IDENTITIES
constexpr unsigned char kIdentitiesAnswer = 12;   // SSH_AGENT_IDENTITIES_ANSWER

using Clock = std::chrono::steady_clock;

// A connection to an agent: a Unix socket, or on Windows a named pipe
// (the OpenSSH agent service listens on \\.\pipe\openssh-ssh-agent).
class AgentChannel {
public:
    AgentChannel() = default;
    AgentChannel(const AgentChannel&) = delete;
    AgentChannel& operator=(const AgentChannel&) = delete;
    ~AgentChannel() { close(); }

#ifdef _WIN32
    bool open(const std::string& path, std::string* error) {
        const int n = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
        std::wstring wpath(static_cast<std::size_t>(n), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, wpath.data(), n);
        h_ = CreateFileW(wpath.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h_ == INVALID_HANDLE_VALUE) {
            if (error) *error = path + ": cannot connect (error " + std::to_string(GetLastError()) + ")";
            return false;
        }
        return true;
    }
    bool send(const void* data, std::size_t n) {
        DWORD written = 0;
        return WriteFile(h_, data, static_cast<DWORD>(n), &written, nullptr) && written == n;
    }
    // The agent service answers promptly; the deadline isn't enforced on pipes.
    bool readFully(unsigned char* buf, std::size_t n, Clock::time_point) {
        std::size_t got = 0;
        while (got < n) {
            DWORD k = 0;
            if (!ReadFile(h_, buf + got, static_cast<DWORD>(n - got), &k, nullptr) || k == 0) return false;
            got += k;
        }
        return true;
    }
    void close() {
        if (h_ != INVALID_HANDLE_VALUE) CloseHandle(h_);
        h_ = INVALID_HANDLE_VALUE;
    }

private:
    HANDLE h_ = INVALID_HANDLE_VALUE;
#else
    bool open(const std::string& path, std::string* error) {
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        if (path.size() >= sizeof addr.sun_path) {
            if (error) *error = "socket path too long";
            return false;
        }
        std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
        fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd_ < 0 || connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
            if (error) *error = path + ": " + std::strerror(errno);
            close();
            return false;
        }
        return true;
    }
    bool send(const void* data, std::size_t n) {
        return ::send(fd_, data, n, MSG_NOSIGNAL) == static_cast<ssize_t>(n);
    }
    // Reads exactly n bytes before the deadline.
    bool readFully(unsigned char* buf, std::size_t n, Clock::time_point deadline) {
        std::size_t got = 0;
        while (got < n) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
            pollfd p{fd_, POLLIN, 0};
            const int r = poll(&p, 1, left > 0 ? static_cast<int>(left) : 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return false;
            const ssize_t k = read(fd_, buf + got, n - got);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) return false;
            got += static_cast<std::size_t>(k);
        }
        return true;
    }
    void close() {
        if (fd_ >= 0) ::close(fd_);
        fd_ = -1;
    }

private:
    int fd_ = -1;
#endif
};

std::uint32_t be32(const unsigned char* p) {
    return (std::uint32_t(p[0]) << 24) | (std::uint32_t(p[1]) << 16) | (std::uint32_t(p[2]) << 8) | p[3];
}

// Reads an SSH wire-format string at `pos`.
bool wireString(const std::string& data, std::size_t& pos, std::string* out) {
    if (pos + 4 > data.size()) return false;
    const std::uint32_t n = be32(reinterpret_cast<const unsigned char*>(data.data()) + pos);
    pos += 4;
    if (n > data.size() - pos) return false;
    if (out) *out = data.substr(pos, n);
    pos += n;
    return true;
}

}  // namespace

std::string keyBlobType(const std::string& blob) {
    std::size_t pos = 0;
    std::string type;
    return wireString(blob, pos, &type) ? type : std::string();
}

namespace {

// Sends SSH_AGENTC_REQUEST_IDENTITIES and returns the answer's body (type byte first).
std::optional<std::string> requestIdentities(const std::string& socketPath, std::chrono::milliseconds timeout,
                                             std::string* error) {
    auto fail = [&](std::string msg) -> std::optional<std::string> {
        if (error) *error = std::move(msg);
        return std::nullopt;
    };
    if (socketPath.empty()) return fail("SSH_AUTH_SOCK is not set");
    AgentChannel channel;
    std::string openError;
    if (!channel.open(socketPath, &openError)) return fail(openError);
    const auto deadline = Clock::now() + timeout;
    const unsigned char request[] = {0, 0, 0, 1, kRequestIdentities};
    unsigned char header[4];
    if (!channel.send(request, sizeof request) || !channel.readFully(header, sizeof header, deadline))
        return fail(socketPath + ": no answer from the agent");
    const std::uint32_t length = be32(header);
    if (length < 5 || length > 1024 * 1024) return fail(socketPath + ": not an ssh agent");
    std::string body(length, '\0');
    if (!channel.readFully(reinterpret_cast<unsigned char*>(body.data()), length, deadline) ||
        static_cast<unsigned char>(body[0]) != kIdentitiesAnswer)
        return fail(socketPath + ": not an ssh agent");
    return body;
}

}  // namespace

std::optional<std::vector<AgentIdentity>> listAgentIdentities(const std::string& socketPath, std::string* error,
                                                              std::chrono::milliseconds timeout) {
    const auto body = requestIdentities(socketPath, timeout, error);
    if (!body) return std::nullopt;
    const std::uint32_t count = be32(reinterpret_cast<const unsigned char*>(body->data()) + 1);
    std::vector<AgentIdentity> ids;
    std::size_t pos = 5;
    for (std::uint32_t i = 0; i < count; ++i) {
        AgentIdentity id;
        if (!wireString(*body, pos, &id.blob) || !wireString(*body, pos, &id.comment)) {
            if (error) *error = "malformed answer from the agent";
            return std::nullopt;
        }
        ids.push_back(std::move(id));
    }
    return ids;
}

std::optional<PrivateKeyInfo> inspectPrivateKey(const std::string& text) {
    // The PEM armour: "-----BEGIN <label>-----" ... "-----END <label>-----"
    const auto begin = text.find("-----BEGIN ");
    if (begin == std::string::npos) return std::nullopt;
    const auto labelEnd = text.find("-----", begin + 11);
    if (labelEnd == std::string::npos) return std::nullopt;
    const std::string label = text.substr(begin + 11, labelEnd - begin - 11);
    const auto bodyStart = text.find('\n', labelEnd);
    const auto end = text.find("-----END " + label + "-----");
    if (bodyStart == std::string::npos || end == std::string::npos || end < bodyStart) return std::nullopt;
    const std::string body = text.substr(bodyStart + 1, end - bodyStart - 1);

    PrivateKeyInfo info;
    if (label == "OPENSSH PRIVATE KEY") {
        info.format = "openssh";
        std::string b64;
        for (const char c : body)
            if (c != '\n' && c != '\r' && c != ' ' && c != '\t') b64 += c;
        const auto raw = base64DecodeStrict(b64);
        static const std::string magic("openssh-key-v1\0", 15);
        if (!raw || raw->compare(0, magic.size(), magic) != 0) return std::nullopt;
        // cipher, kdf, kdf options, key count, then the public keys in the clear.
        std::size_t pos = magic.size();
        std::string cipher;
        if (!wireString(*raw, pos, &cipher) || !wireString(*raw, pos, nullptr) || !wireString(*raw, pos, nullptr) ||
            pos + 4 > raw->size())
            return std::nullopt;
        const std::uint32_t keys = be32(reinterpret_cast<const unsigned char*>(raw->data()) + pos);
        pos += 4;
        if (keys >= 1 && !wireString(*raw, pos, &info.publicBlob)) return std::nullopt;
        info.encrypted = cipher != "none";
        return info;
    }
    if (label == "RSA PRIVATE KEY" || label == "EC PRIVATE KEY" || label == "DSA PRIVATE KEY") {
        info.format = "pem";
        info.encrypted = body.find("Proc-Type: 4,ENCRYPTED") != std::string::npos;
        return info;
    }
    if (label == "PRIVATE KEY" || label == "ENCRYPTED PRIVATE KEY") {
        info.format = "pkcs8";
        info.encrypted = label == "ENCRYPTED PRIVATE KEY";
        return info;
    }
    return std::nullopt;
}

AgentStatus probeAgent(const std::string& socketPath, std::chrono::milliseconds timeout) {
    AgentStatus st;
    const auto body = requestIdentities(socketPath, timeout, &st.error);
    if (!body) return st;
    st.reachable = true;
    st.keys = static_cast<int>(be32(reinterpret_cast<const unsigned char*>(body->data()) + 1));
    return st;
}

std::map<std::string, std::string> askpassEnvironment() {
    const std::string self = selfExecutablePath();
    if (self.empty()) return {};
    return {{"SSH_ASKPASS", self},
            {"SSH_ASKPASS_REQUIRE", "force"},  // there's no terminal to ask on anyway
            {"MAGSHELL_ASKPASS", "1"}};
}

std::vector<std::string> findPkcs11Providers(const std::string& root) {
    namespace fs = std::filesystem;
    static const char* const libDirs[] = {"/usr/lib64", "/usr/lib", "/usr/local/lib64", "/usr/local/lib",
                                          "/usr/lib/x86_64-linux-gnu", "/usr/lib/aarch64-linux-gnu"};
    static const char* const wellKnown[] = {"opensc-pkcs11.so", "libykcs11.so", "libykcs11.so.2",
                                            "libtpm2_pkcs11.so", "p11-kit-proxy.so"};
    std::vector<std::string> found;
    std::error_code ec;
    auto add = [&](const fs::path& p) {
        if (!fs::is_regular_file(p, ec) && !fs::is_symlink(p, ec)) return;
        // Report the path as it is on the system, not under the test root.
        std::string s = p.string();
        if (!root.empty() && s.rfind(root, 0) == 0) s = s.substr(root.size());
        if (std::find(found.begin(), found.end(), s) == found.end()) found.push_back(s);
    };
    std::vector<std::string> dirs(std::begin(libDirs), std::end(libDirs));
    if (inFlatpak() && root.empty()) dirs.insert(dirs.begin(), "/app/lib");  // the Flatpak's OpenSC
    for (const std::string& dir : dirs) {
        const fs::path base = fs::path(root + dir);
        for (const auto& entry : fs::directory_iterator(base / "pkcs11", ec))
            if (entry.path().extension() == ".so") add(entry.path());
        for (const char* name : wellKnown) add(base / name);
    }
    std::sort(found.begin(), found.end());
    return found;
}

std::string agentBaseDir() {
    namespace fs = std::filesystem;
    std::error_code ec;
    for (const char* var : {"XDG_RUNTIME_DIR", "TMPDIR"}) {
        const char* v = std::getenv(var);
        if (!v || !*v || !fs::is_directory(v, ec)) continue;
#ifndef _WIN32
        if (access(v, W_OK) != 0) continue;  // e.g. a confined process may not write there
#endif
        return v;
    }
    const fs::path tmp = fs::temp_directory_path(ec);
    return ec ? std::string("/tmp") : tmp.string();
}

std::string makePrivateDirectory(const std::string& baseDir, const std::string& prefix, std::string* error) {
#ifdef _WIN32
    (void)baseDir;
    (void)prefix;
    if (error) *error = "not used on Windows";
    return {};
#else
    namespace fs = std::filesystem;
    std::vector<std::string> candidates{baseDir};
    for (const char* var : {"XDG_RUNTIME_DIR", "TMPDIR"})
        if (const char* v = std::getenv(var); v && *v) candidates.emplace_back(v);
    std::error_code ec;
    if (const fs::path t = fs::temp_directory_path(ec); !ec) candidates.push_back(t.string());
    candidates.emplace_back("/tmp");

    std::string last = "no usable directory";
    std::vector<std::string> tried;
    for (std::string dir : candidates) {
        while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
        if (dir.empty() || std::find(tried.begin(), tried.end(), dir) != tried.end()) continue;
        tried.push_back(dir);
        std::string tmpl = dir + "/" + prefix + "XXXXXX";
        if (tmpl.size() + std::strlen("/agent.sock") >= sizeof(sockaddr_un{}.sun_path)) {
            last = dir + ": path too long for a socket";
            continue;
        }
        if (mkdtemp(tmpl.data())) return tmpl;
        last = dir + ": " + std::strerror(errno);
    }
    if (error) *error = last;
    return {};
#endif
}

SshAgentProcess::~SshAgentProcess() { stop(); }

#ifdef _WIN32

// Windows' OpenSSH agent is a system service ("OpenSSH Authentication
// Agent"); magshell doesn't run agents of its own there.
bool SshAgentProcess::start(const std::string&, const std::string&, std::string* error, std::chrono::milliseconds,
                            const std::map<std::string, std::string>&) {
    if (error)
        *error = "magshell can't start its own agent on Windows; start the OpenSSH Authentication Agent service";
    return false;
}

void SshAgentProcess::stop() {}

#else

bool SshAgentProcess::start(const std::string& program, const std::string& baseDir, std::string* error,
                            std::chrono::milliseconds timeout, const std::map<std::string, std::string>& env) {
    auto fail = [&](std::string msg) {
        if (error) *error = std::move(msg);
        stop();
        return false;
    };
    stop();

    std::string dirError;
    dir_ = makePrivateDirectory(baseDir, "magshell-agent-", &dirError);  // 0700
    if (dir_.empty()) return fail(dirError);
    socket_ = dir_ + "/agent.sock";
    if (socket_.size() >= sizeof(sockaddr_un{}.sun_path)) return fail("socket path too long: " + socket_);

    // The child's environment, built before fork (no allocation after it).
    std::vector<std::string> envStrings;
    for (char** e = environ; *e; ++e) {
        const std::string entry = *e;
        if (!env.count(entry.substr(0, entry.find('=')))) envStrings.push_back(entry);
    }
    for (const auto& [k, v] : env) envStrings.push_back(k + "=" + v);
    std::vector<char*> envp;
    for (auto& e : envStrings) envp.push_back(e.data());
    envp.push_back(nullptr);

    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid < 0) return fail(std::string("fork: ") + std::strerror(errno));
    if (pid == 0) {
#ifdef __linux__
        // Take the agent down with us, even if we crash.
        prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != parent) _exit(1);
#else
        (void)parent;
#endif
        // Our own process group: a Ctrl+C meant for magshell's terminal must
        // not kill the agent before magshell has finished with it.
        setpgid(0, 0);
        const int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
        }
        environ = envp.data();
        if (inFlatpak()) {
            // ssh-agent only loads PKCS#11 modules from /usr/lib*/ and /usr/local/lib*/
            // by default; the Flatpak's own (OpenSC) are in /app/lib.
            execlp(program.c_str(), program.c_str(), "-D", "-a", socket_.c_str(), "-P",
                   "/usr/lib*/*,/usr/local/lib*/*,/app/lib*/*", static_cast<char*>(nullptr));
        }
        execlp(program.c_str(), program.c_str(), "-D", "-a", socket_.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    pid_ = pid;

    // Wait for it to answer on its socket.
    const auto deadline = Clock::now() + timeout;
    std::string last;
    for (;;) {
        int status = 0;
        if (waitpid(pid_, &status, WNOHANG) == pid_) {
            pid_ = -1;
            if (WIFEXITED(status) && WEXITSTATUS(status) == 127) return fail("could not run " + program);
            return fail(program + " exited before it was ready" +
                        (WIFEXITED(status) ? " (status " + std::to_string(WEXITSTATUS(status)) + ")" : std::string()));
        }
        const AgentStatus st = probeAgent(socket_, std::chrono::milliseconds(500));
        if (st.reachable) return true;
        last = st.error;
        if (Clock::now() >= deadline) return fail(program + " did not start: " + last);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}

void SshAgentProcess::stop() {
    if (pid_ > 0) {
        kill(pid_, SIGTERM);
        const auto deadline = Clock::now() + std::chrono::seconds(2);
        int status = 0;
        while (waitpid(pid_, &status, WNOHANG) == 0) {
            if (Clock::now() >= deadline) {
                kill(pid_, SIGKILL);
                waitpid(pid_, &status, 0);
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        pid_ = -1;
    }
    // ssh-agent removes its socket on SIGTERM; make sure, then the directory.
    if (!socket_.empty()) unlink(socket_.c_str());
    if (!dir_.empty()) rmdir(dir_.c_str());
    socket_.clear();
    dir_.clear();
}

#endif

}  // namespace magshell

namespace magshell {

AgentSession::AgentSession(std::string program) : program_(std::move(program)) {}

// Makes `upstream` the agent in use: directly through SSH_AUTH_SOCK, or
// behind the proxy (which then stays what SSH_AUTH_SOCK names).
void AgentSession::use(const std::string& upstream) {
    upstream_ = upstream;
    if (proxy_ && proxy_->running()) {
        proxy_->setUpstream(upstream);
        setEnvironmentVariable("SSH_AUTH_SOCK", proxy_->socketPath());
    } else {
        setEnvironmentVariable("SSH_AUTH_SOCK", upstream);
    }
}

std::string AgentSession::ensure() {
    const char* env = std::getenv("SSH_AUTH_SOCK");
    std::string sock = env ? env : "";
#ifdef _WIN32
    // Windows' OpenSSH talks to its agent service here unless told otherwise.
    if (sock.empty()) sock = "\\\\.\\pipe\\openssh-ssh-agent";
#endif
    const AgentStatus st = probeAgent(sock);
    std::string note;
    if (st.reachable) {
        sessionSock_ = sock;
        upstream_ = sock;
        if (const char* pid = std::getenv("SSH_AGENT_PID")) sessionPid_ = pid;
        note = "using the session's agent (" + std::to_string(st.keys) + (st.keys == 1 ? " key)" : " keys)");
    } else {
        std::string error;
        if (!startPrivate(&error)) return "no agent is running (" + st.error + ") and starting one failed: " + error;
        note = "no agent was running (" + st.error + ")\n" +
               "started one for as long as magshell runs; add keys with Agent > Add Keys";
    }
    if (serialize_) {
        auto proxy = std::make_unique<AgentProxy>();
        if (proxy->start(agentBaseDir(), upstream_, &proxyError_)) {
            proxy_ = std::move(proxy);
            use(upstream_);
            note += "\nsigning requests go to the agent one at a time (for hardware keys)";
        } else {
            note += "\ncould not start the signing queue, so signing requests aren't serialized: " + proxyError_;
        }
    }
    return note;
}

bool AgentSession::startPrivate(std::string* error) {
    auto agent = std::make_unique<SshAgentProcess>();
    if (!agent->start(program_, agentBaseDir(), error, std::chrono::seconds(5), agentEnv_)) return false;
    use(agent->socketPath());
    setEnvironmentVariable("SSH_AGENT_PID", std::to_string(agent->pid()));
    own_ = std::move(agent);  // replaces (and stops) an earlier private agent
    return true;
}

bool AgentSession::returnToSession(std::string* error) {
    if (sessionSock_.empty()) {
        if (error) *error = "there was no agent when magshell started";
        return false;
    }
    use(sessionSock_);
    if (sessionPid_) setEnvironmentVariable("SSH_AGENT_PID", *sessionPid_);
    else unsetEnvironmentVariable("SSH_AGENT_PID");
    own_.reset();
    return true;
}

}  // namespace magshell
