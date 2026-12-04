// End-to-end test of the bootstrap and agent, using a local /bin/sh instead
// of ssh (the same path as ansible_connection=local). Needs python3 >= 3.6.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>

#include <csignal>
#include <sys/types.h>

#include "Connection.h"

using namespace magshell;
using nlohmann::json;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static bool waitFor(const Connection& c, ConnectionState want, int seconds = 15) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (std::chrono::steady_clock::now() < deadline) {
        const auto st = c.state();
        if (st == want) return true;
        if (st == ConnectionState::Failed && want != ConnectionState::Failed) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return false;
}

static std::optional<json> roundTrip(Connection& c, json req) {
    std::mutex m;
    std::condition_variable cv;
    std::optional<json> reply;
    if (!c.request(std::move(req), [&](const json& r) {
            std::lock_guard lock(m);
            reply = r;
            cv.notify_one();
        }))
        return std::nullopt;
    std::unique_lock lock(m);
    cv.wait_for(lock, std::chrono::seconds(10), [&] { return reply.has_value(); });
    return reply;
}

static ConnectionCallbacks logToStderr() {
    ConnectionCallbacks cb;
    cb.onLog = [](const std::string& line) { std::cerr << "  log: " << line << "\n"; };
    return cb;
}

int main() {
    // Command construction for ssh hosts
    {
        std::string error;
        const auto argv = buildConnectCommand(
            "web1", {{"ansible_host", "10.0.0.1"}, {"ansible_user", "deploy"},
                     {"ansible_port", "2222"}, {"ansible_ssh_common_args", "-o ProxyJump=bastion"}},
            &error);
        CHECK(argv.size() >= 3 && argv[0] == "ssh");
        CHECK(argv.size() >= 2 && argv[argv.size() - 2] == "10.0.0.1");
        CHECK(std::find(argv.begin(), argv.end(), "deploy") != argv.end());
        CHECK(std::find(argv.begin(), argv.end(), "2222") != argv.end());
        CHECK(std::find(argv.begin(), argv.end(), "ProxyJump=bastion") != argv.end());
        // The remote command must survive csh: no single quotes inside, no '!', no newlines.
        const std::string& remote = argv.back();
        CHECK(remote.rfind("/bin/sh -c '", 0) == 0);
        const std::string inner = remote.substr(12, remote.size() - 13);
        CHECK(inner.find('\'') == std::string::npos);
        CHECK(inner.find('!') == std::string::npos);
        CHECK(inner.find('\n') == std::string::npos);

        CHECK(buildConnectCommand("x", {{"ansible_python_interpreter", "py; rm -rf /"}}, &error)
                  .empty());
        CHECK(buildConnectCommand("x", {{"ansible_connection", "winrm"}}, &error).empty());
        CHECK(buildConnectCommand("x", {{"ansible_host", "{{ lookup('x') }}"}}, &error).empty());
    }

    // Full round trip through the agent
    {
        std::string error;
        auto argv = buildConnectCommand("local", {{"ansible_connection", "local"}}, &error);
        Connection c(argv, logToStderr());
        c.start();
        CHECK(waitFor(c, ConnectionState::Connected));
        if (c.state() != ConnectionState::Connected) std::cerr << "  detail: " << c.detail() << "\n";
        CHECK(c.info().value("python", "").rfind("3.", 0) == 0);

        const auto pong = roundTrip(c, {{"op", "ping"}});
        CHECK(pong && pong->value("ok", false));

        const auto r = roundTrip(c, {{"op", "exec"}, {"shell", "echo hello; echo oops >&2; exit 3"}});
        CHECK(r && r->value("ok", false));
        if (r) {
            const auto res = r->value("result", json::object());
            CHECK(res.value("stdout", "") == "hello\n");
            CHECK(res.value("stderr", "") == "oops\n");
            CHECK(res.value("rc", 0) == 3);
        }

        const auto bad = roundTrip(c, {{"op", "nope"}});
        CHECK(bad && !bad->value("ok", true));

        c.disconnect();
        CHECK(waitFor(c, ConnectionState::Disconnected));
    }

    // Keepalive: latency gets measured, and a frozen agent is detected
    {
        std::string error;
        auto argv = buildConnectCommand("local", {{"ansible_connection", "local"}}, &error);
        Connection c(argv, logToStderr());
        c.setKeepalive(std::chrono::milliseconds(200), std::chrono::milliseconds(1000));
        c.start();
        CHECK(waitFor(c, ConnectionState::Connected));
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (!c.latency() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        CHECK(c.latency().has_value());

        // Freeze the agent; the missed ping triggers SIGTERM, delivered once resumed.
        const pid_t agent = c.info().value("pid", 0);
        CHECK(agent > 0);
        if (agent > 0) {
            kill(agent, SIGSTOP);
            std::this_thread::sleep_for(std::chrono::milliseconds(1800));
            kill(agent, SIGCONT);
            CHECK(waitFor(c, ConnectionState::Failed));
            CHECK(c.detail().find("not responding") != std::string::npos ||
                  c.detail().find("stopped responding") != std::string::npos);
        }
    }

    // No usable interpreter -> clear failure
    {
        Connection c({"/bin/sh", "-c", bootstrapScript({"magshell-no-such-python"})}, {});
        c.start();
        CHECK(waitFor(c, ConnectionState::Failed));
        CHECK(c.detail().find("Python") != std::string::npos);
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
