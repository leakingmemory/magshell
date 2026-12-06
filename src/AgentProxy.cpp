#include "AgentProxy.h"

#ifdef _WIN32

// The Windows version (named pipes) is still to come; without it magshell
// talks to the agent directly and signing isn't queued.
namespace magshell {

AgentProxy::~AgentProxy() = default;

bool AgentProxy::start(const std::string&, const std::string& upstream, std::string* error) {
    setUpstream(upstream);
    if (error) *error = "not available on Windows yet";
    return false;
}

void AgentProxy::stop() {}
void AgentProxy::setUpstream(const std::string& upstream) {
    std::lock_guard lock(upstreamMutex_);
    upstream_ = upstream;
}
std::string AgentProxy::upstream() const {
    std::lock_guard lock(upstreamMutex_);
    return upstream_;
}
void AgentProxy::acceptLoop() {}
void AgentProxy::serve(int, std::uint64_t) {}
void AgentProxy::reapFinished() {}

}  // namespace magshell

#else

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

    std::string tmpl = baseDir + "/magshell-proxy-XXXXXX";
    if (!mkdtemp(tmpl.data())) return fail(baseDir + ": " + std::strerror(errno));
    dir_ = tmpl;
    socket_ = dir_ + "/agent.sock";

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_.size() >= sizeof addr.sun_path) return fail("socket path too long: " + socket_);
    std::memcpy(addr.sun_path, socket_.c_str(), socket_.size() + 1);
    listenFd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listenFd_ < 0) return fail(std::string("socket: ") + std::strerror(errno));
    if (bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(listenFd_, 64) != 0)
        return fail(socket_ + ": " + std::strerror(errno));
    acceptThread_ = std::thread(&AgentProxy::acceptLoop, this);
    return true;
}

void AgentProxy::stop() {
    stopping_ = true;
    if (listenFd_ >= 0) shutdown(listenFd_, SHUT_RDWR);
    if (acceptThread_.joinable()) acceptThread_.join();
    if (listenFd_ >= 0) close(listenFd_);
    listenFd_ = -1;

    // Unblock the client threads, then wait for them.
    std::map<std::uint64_t, std::thread> clients;
    {
        std::lock_guard lock(clientsMutex_);
        for (auto& [id, fds] : clientFds_)
            for (const int fd : fds) shutdown(fd, SHUT_RDWR);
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
        clients_[id] = std::thread(&AgentProxy::serve, this, client, id);
    }
}

void AgentProxy::serve(int client, std::uint64_t id) {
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

#endif
