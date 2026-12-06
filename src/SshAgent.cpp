#include "SshAgent.h"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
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

}  // namespace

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
                            std::chrono::milliseconds timeout) {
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
