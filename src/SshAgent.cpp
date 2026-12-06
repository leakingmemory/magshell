#include "SshAgent.h"

#include "AuthorizedKeys.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif

extern char** environ;

namespace magshell {

namespace {

constexpr unsigned char kRequestIdentities = 11;  // SSH_AGENTC_REQUEST_IDENTITIES
constexpr unsigned char kIdentitiesAnswer = 12;   // SSH_AGENT_IDENTITIES_ANSWER

using Clock = std::chrono::steady_clock;

int msLeft(Clock::time_point deadline) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
    return left > 0 ? static_cast<int>(left) : 0;
}

// Reads exactly n bytes before the deadline.
bool readFully(int fd, unsigned char* buf, std::size_t n, Clock::time_point deadline) {
    std::size_t got = 0;
    while (got < n) {
        pollfd p{fd, POLLIN, 0};
        const int r = poll(&p, 1, msLeft(deadline));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        const ssize_t k = read(fd, buf + got, n - got);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return false;
        got += static_cast<std::size_t>(k);
    }
    return true;
}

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

std::optional<std::vector<AgentIdentity>> listAgentIdentities(const std::string& socketPath, std::string* error,
                                                              std::chrono::milliseconds timeout) {
    auto fail = [&](std::string msg) -> std::optional<std::vector<AgentIdentity>> {
        if (error) *error = std::move(msg);
        return std::nullopt;
    };
    if (socketPath.empty()) return fail("SSH_AUTH_SOCK is not set");
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socketPath.size() >= sizeof addr.sun_path) return fail("socket path too long");
    std::memcpy(addr.sun_path, socketPath.c_str(), socketPath.size() + 1);
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return fail(std::string("socket: ") + std::strerror(errno));
    const auto deadline = Clock::now() + timeout;
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        const std::string err = socketPath + ": " + std::strerror(errno);
        close(fd);
        return fail(err);
    }
    const unsigned char request[] = {0, 0, 0, 1, kRequestIdentities};
    unsigned char header[4];
    if (send(fd, request, sizeof request, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof request) ||
        !readFully(fd, header, sizeof header, deadline)) {
        close(fd);
        return fail("no answer from the agent");
    }
    const std::uint32_t length = be32(header);
    if (length < 5 || length > 1024 * 1024) {
        close(fd);
        return fail("not an ssh agent");
    }
    std::string body(length, '\0');
    const bool ok = readFully(fd, reinterpret_cast<unsigned char*>(body.data()), length, deadline);
    close(fd);
    if (!ok || static_cast<unsigned char>(body[0]) != kIdentitiesAnswer) return fail("not an ssh agent");

    const std::uint32_t count = be32(reinterpret_cast<const unsigned char*>(body.data()) + 1);
    std::vector<AgentIdentity> ids;
    std::size_t pos = 5;
    for (std::uint32_t i = 0; i < count; ++i) {
        AgentIdentity id;
        if (!wireString(body, pos, &id.blob) || !wireString(body, pos, &id.comment))
            return fail("malformed answer from the agent");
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
    if (socketPath.empty()) {
        st.error = "SSH_AUTH_SOCK is not set";
        return st;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socketPath.size() >= sizeof addr.sun_path) {
        st.error = "socket path too long";
        return st;
    }
    std::memcpy(addr.sun_path, socketPath.c_str(), socketPath.size() + 1);

    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        st.error = std::string("socket: ") + std::strerror(errno);
        return st;
    }
    const auto deadline = Clock::now() + timeout;
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        st.error = socketPath + ": " + std::strerror(errno);
        close(fd);
        return st;
    }
    const unsigned char request[] = {0, 0, 0, 1, kRequestIdentities};
    unsigned char header[5];
    if (send(fd, request, sizeof request, MSG_NOSIGNAL) != static_cast<ssize_t>(sizeof request) ||
        !readFully(fd, header, sizeof header, deadline)) {
        st.error = socketPath + ": no answer from the agent";
        close(fd);
        return st;
    }
    const std::uint32_t length = be32(header);
    unsigned char count[4];
    if (header[4] != kIdentitiesAnswer || length < 5 || length > 256 * 1024 ||
        !readFully(fd, count, sizeof count, deadline)) {
        st.error = socketPath + ": not an ssh agent";
        close(fd);
        return st;
    }
    close(fd);
    st.reachable = true;
    st.keys = static_cast<int>(be32(count));
    return st;
}

std::map<std::string, std::string> askpassEnvironment() {
    char buf[4096];
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof buf - 1);
    if (n <= 0) return {};
    return {{"SSH_ASKPASS", std::string(buf, static_cast<std::size_t>(n))},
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
    for (const char* dir : libDirs) {
        const fs::path base = fs::path(root + dir);
        for (const auto& entry : fs::directory_iterator(base / "pkcs11", ec))
            if (entry.path().extension() == ".so") add(entry.path());
        for (const char* name : wellKnown) add(base / name);
    }
    std::sort(found.begin(), found.end());
    return found;
}

std::string agentBaseDir() {
    for (const char* var : {"XDG_RUNTIME_DIR", "TMPDIR"}) {
        const char* v = std::getenv(var);
        struct stat st {};
        if (v && *v && stat(v, &st) == 0 && S_ISDIR(st.st_mode) && access(v, W_OK) == 0) return v;
    }
    return "/tmp";
}

SshAgentProcess::~SshAgentProcess() { stop(); }

bool SshAgentProcess::start(const std::string& program, const std::string& baseDir, std::string* error,
                            std::chrono::milliseconds timeout, const std::map<std::string, std::string>& env) {
    auto fail = [&](std::string msg) {
        if (error) *error = std::move(msg);
        stop();
        return false;
    };
    stop();

    std::string tmpl = baseDir + "/magshell-agent-XXXXXX";
    if (!mkdtemp(tmpl.data())) return fail(baseDir + ": " + std::strerror(errno));
    dir_ = tmpl;  // mkdtemp makes it 0700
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

}  // namespace magshell

namespace magshell {

AgentSession::AgentSession(std::string program) : program_(std::move(program)) {}

// Makes `upstream` the agent in use: directly through SSH_AUTH_SOCK, or
// behind the proxy (which then stays what SSH_AUTH_SOCK names).
void AgentSession::use(const std::string& upstream) {
    upstream_ = upstream;
    if (proxy_ && proxy_->running()) {
        proxy_->setUpstream(upstream);
        setenv("SSH_AUTH_SOCK", proxy_->socketPath().c_str(), 1);
    } else {
        setenv("SSH_AUTH_SOCK", upstream.c_str(), 1);
    }
}

std::string AgentSession::ensure() {
    const char* env = std::getenv("SSH_AUTH_SOCK");
    const std::string sock = env ? env : "";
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
    setenv("SSH_AGENT_PID", std::to_string(agent->pid()).c_str(), 1);
    own_ = std::move(agent);  // replaces (and stops) an earlier private agent
    return true;
}

bool AgentSession::returnToSession(std::string* error) {
    if (sessionSock_.empty()) {
        if (error) *error = "there was no agent when magshell started";
        return false;
    }
    use(sessionSock_);
    if (sessionPid_) setenv("SSH_AGENT_PID", sessionPid_->c_str(), 1);
    else unsetenv("SSH_AGENT_PID");
    own_.reset();
    return true;
}

}  // namespace magshell
