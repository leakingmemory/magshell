// Probing an ssh agent, and starting and stopping our own (with a fake ssh-agent).
#include <chrono>
#include <cstring>
#include <functional>
#include <csignal>
#include <filesystem>
#include <iostream>
#include <thread>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "SshAgent.h"

using namespace magshell;
namespace fs = std::filesystem;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static bool waitUntil(const std::function<bool()>& f, int ms = 3000) {
    for (int i = 0; i < ms / 20; ++i) {
        if (f()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return f();
}

int main(int, char** argv0) {
    const fs::path here = fs::absolute(argv0[0]).parent_path();
    const std::string fake = (here / "fake_ssh_agent").string();
    const fs::path base = here / "agent-test";
    fs::remove_all(base);
    fs::create_directories(base);

    // Nothing there, or nothing set
    {
        CHECK(!probeAgent("").reachable);
        const AgentStatus st = probeAgent((base / "nope.sock").string());
        CHECK(!st.reachable && !st.error.empty());
    }
    // A socket that isn't an agent: accepts and hangs up
    {
        const std::string path = (base / "mute.sock").string();
        const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, path.c_str(), sizeof addr.sun_path - 1);
        CHECK(bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0 && listen(fd, 1) == 0);
        std::thread t([fd] {
            const int c = accept(fd, nullptr, nullptr);
            if (c >= 0) close(c);
        });
        const AgentStatus st = probeAgent(path, std::chrono::milliseconds(500));
        CHECK(!st.reachable);
        t.join();
        close(fd);
    }
    // Start, probe, stop
    {
        setenv("FAKE_AGENT_KEYS", "3", 1);
        SshAgentProcess agent;
        std::string error;
        CHECK(agent.start(fake, base.string(), &error));
        if (!error.empty()) std::cerr << "  " << error << "\n";
        CHECK(agent.running() && agent.pid() > 0);
        const std::string sock = agent.socketPath();
        const fs::path dir = fs::path(sock).parent_path();
        CHECK(dir.parent_path() == base);
        struct stat st {};
        CHECK(stat(dir.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700);
        const AgentStatus probe = probeAgent(sock);
        CHECK(probe.reachable && probe.keys == 3);

        const pid_t pid = agent.pid();
        agent.stop();
        CHECK(!agent.running());
        CHECK(!fs::exists(sock) && !fs::exists(dir));
        CHECK(kill(pid, 0) != 0);  // reaped
        unsetenv("FAKE_AGENT_KEYS");
    }
    // Destruction stops it too
    {
        std::string sock;
        {
            SshAgentProcess agent;
            CHECK(agent.start(fake, base.string(), nullptr));
            sock = agent.socketPath();
        }
        CHECK(!sock.empty() && !fs::exists(sock));
    }
    // A program that isn't there, or exits at once
    {
        SshAgentProcess agent;
        std::string error;
        CHECK(!agent.start("/nonexistent/magshell-no-agent", base.string(), &error));
        CHECK(error.find("could not run") != std::string::npos);
        CHECK(!agent.start("/bin/false", base.string(), &error));
        CHECK(error.find("exited") != std::string::npos);
        // No agent directories left behind
        for (const auto& e : fs::directory_iterator(base))
            CHECK(e.path().filename().string().rfind("magshell-agent-", 0) != 0);
    }
    // If magshell dies without cleaning up, the agent follows (Linux)
    {
        int fds[2];
        CHECK(pipe(fds) == 0);
        const pid_t child = fork();
        if (child == 0) {
            close(fds[0]);
            auto* agent = new SshAgentProcess;  // never destroyed: we "crash"
            if (!agent->start(fake, base.string(), nullptr)) _exit(1);
            const std::string sock = agent->socketPath();
            (void)!write(fds[1], sock.c_str(), sock.size());
            _exit(0);
        }
        close(fds[1]);
        char buf[512] = {};
        const ssize_t n = read(fds[0], buf, sizeof buf - 1);
        close(fds[0]);
        waitpid(child, nullptr, 0);
        const std::string sock(buf, n > 0 ? static_cast<std::size_t>(n) : 0);
        CHECK(!sock.empty());
#ifdef __linux__
        // The fake removes its socket on the SIGTERM the kernel sends it.
        CHECK(waitUntil([&] { return !fs::exists(sock); }));
#endif
    }

    fs::remove_all(base);
    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
