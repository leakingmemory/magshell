// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// End-to-end test of the bootstrap and agent, using a local /bin/sh instead
// of ssh (the same path as ansible_connection=local). Needs python3 >= 3.6.
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <iostream>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sys/types.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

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

// Connects to the local host through the fake sudo/su; returns the final state.
// `timeout`: start-up timeout (0: the default).
// `answer` replies to other prompts (one-time codes): nullopt cancels; unset
// means no onPrompt callback at all. `prompts` collects what was asked.
static ConnectionState becomeLocal(const VarMap& extraVars, const std::string& password,
                                   std::string* detail, json* info = nullptr,
                                   std::function<std::optional<std::string>(const std::string&)> answer = {},
                                   std::vector<std::string>* prompts = nullptr,
                                   std::chrono::milliseconds timeout = std::chrono::milliseconds(0),
                                   std::vector<std::string>* logs = nullptr) {
    VarMap vars = {{"ansible_connection", "local"}};
    vars.insert(extraVars.begin(), extraVars.end());
    std::string error;
    BecomeOptions become;
    become.enabled = true;
    auto argv = buildConnectCommand("local", vars, &error, become);
    if (argv.empty()) {
        *detail = error;
        return ConnectionState::Failed;
    }
    ConnectionCallbacks cb = logToStderr();
    std::mutex logMutex;
    if (logs)
        cb.onLog = [&](const std::string& line) {
            std::lock_guard lock(logMutex);
            logs->push_back(line);
        };
    Connection* self = nullptr;
    if (answer)
        cb.onPrompt = [&](const std::string& prompt) {
            if (prompts) prompts->push_back(prompt);
            // Answered from another thread, like the GUI does.
            std::thread([&, prompt] {
                if (auto a = answer(prompt)) self->answerPrompt(*a);
                else self->cancelPrompt();
            }).detach();
        };
    Connection c(std::move(argv), std::move(cb));
    self = &c;
    if (timeout.count() > 0) c.setStartupTimeout(timeout);
    c.setElevation(password);
    c.start();
    waitFor(c, ConnectionState::Connected);
    const auto st = c.state();
    *detail = c.detail();
    if (info) *info = c.info();
    if (st == ConnectionState::Connected) {
        const auto pong = roundTrip(c, {{"op", "ping"}});
        CHECK(pong && pong->value("ok", false));
    }
    return st;
}

// A pretend sshd on 127.0.0.1 that answers one connection with a line before
// its identification string, then a KEXINIT split over two writes. Returns the port.
static int fakeSshd(std::thread& thread) {
    // CLOEXEC: the agent started later must not inherit (and keep open) the listener.
    const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(fd, 1) != 0) return -1;
    socklen_t len = sizeof addr;
    getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    thread = std::thread([fd] {
        const int c = accept4(fd, nullptr, nullptr, SOCK_CLOEXEC);
        close(fd);
        if (c < 0) return;
        auto u32 = [](std::uint32_t n) {
            return std::string{char(n >> 24), char((n >> 16) & 0xff), char((n >> 8) & 0xff), char(n & 0xff)};
        };
        std::string payload(1, '\x14');
        payload += std::string(16, '\x42');  // cookie
        const char* lists[] = {"sntrup761x25519-sha512@openssh.com,curve25519-sha256,kex-strict-s-v00@openssh.com",
                               "ssh-ed25519,rsa-sha2-512",
                               "aes256-gcm@openssh.com,aes128-ctr",
                               "aes256-gcm@openssh.com,aes128-cbc",
                               "hmac-sha2-256-etm@openssh.com",
                               "hmac-sha2-256-etm@openssh.com",
                               "none", "none", "", ""};
        for (const char* l : lists) payload += u32(static_cast<std::uint32_t>(std::strlen(l))) + l;
        payload += std::string(1, '\0') + u32(0);
        const std::size_t padding = 8 - (5 + payload.size()) % 8 + 4;
        const std::string packet = u32(static_cast<std::uint32_t>(1 + payload.size() + padding)) +
                                   char(padding) + payload + std::string(padding, '\0');
        const std::string hello = "Welcome\r\nSSH-2.0-FakeSSH_1.0 test\r\n" + packet.substr(0, 9);
        (void)!write(c, hello.data(), hello.size());
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        (void)!write(c, packet.data() + 9, packet.size() - 9);
        char buf[256];
        (void)!read(c, buf, sizeof buf);  // the client's identification
        close(c);
    });
    return ntohs(addr.sin_port);
}

static void checkKexinit(const std::optional<json>& reply, int port) {
    CHECK(reply && reply->value("ok", false));
    if (!reply || !reply->value("ok", false)) {
        if (reply) std::cerr << "  " << reply->dump() << "\n";
        return;
    }
    const json& r = (*reply)["result"];
    CHECK(r.value("banner", "") == "SSH-2.0-FakeSSH_1.0 test");
    CHECK(r.value("address", "") == "127.0.0.1" && r.value("port", 0) == port);
    CHECK(r["kex"].size() == 3 && r["kex"][0] == "sntrup761x25519-sha512@openssh.com");
    CHECK(r["ciphers_c2s"][1] == "aes128-ctr" && r["ciphers_s2c"][1] == "aes128-cbc");
    CHECK(r["macs_s2c"].size() == 1 && r["host_key"].size() == 2);
}

int main(int, char** argv0) {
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

    // su tunnel frames, with control characters a terminal may add around them
    {
        std::string dropped;
        auto f = parseTtyFrame("OaGVsbG8K");
        CHECK(f && f->first == 'O' && f->second == "hello\n");
        f = parseTtyFrame(std::string("\x0f" "\x00" "EaGk=" "\r", 8), &dropped);
        CHECK(f && f->first == 'E' && f->second == "hi" && dropped.size() == 3);
        f = parseTtyFrame("Oa" "\x07" "GVsbG8K", &dropped);  // a bell in the middle
        CHECK(f && f->second == "hello\n" && dropped == "\x07");
        CHECK(!parseTtyFrame("Error: something went wrong"));  // a message, not a frame
        CHECK(!parseTtyFrame("Traceback (most recent call last):"));
        CHECK(!parseTtyFrame(""));
        CHECK(!parseTtyFrame("\r"));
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

        // The transport's environment reaches the agent and its commands.
        {
            setenv("MAGSHELL_ENV_REPLACED", "old", 1);
            std::string err;
            Connection e(buildConnectCommand("local", {{"ansible_connection", "local"}}, &err), logToStderr());
            e.setEnvironment({{"MAGSHELL_ENV_ADDED", "from magshell"}, {"MAGSHELL_ENV_REPLACED", "new"}});
            e.start();
            CHECK(waitFor(e, ConnectionState::Connected));
            const auto env = roundTrip(e, {{"op", "exec"},
                                           {"shell", "echo \"$MAGSHELL_ENV_ADDED|$MAGSHELL_ENV_REPLACED\""}});
            CHECK(env && env->value("result", json::object()).value("stdout", "") == "from magshell|new\n");
            e.disconnect();
            unsetenv("MAGSHELL_ENV_REPLACED");
        }

        const auto bad = roundTrip(c, {{"op", "nope"}});
        CHECK(bad && !bad->value("ok", true));

        // Large requests from several threads at once (as a copy's chunks and the
        // keepalive's pings): the writer thread keeps every one whole and in order.
        {
            constexpr int kThreads = 4, kEach = 10;
            const std::string pad(700 * 1024, 'x');
            std::mutex m;
            std::condition_variable cv;
            int replies = 0, good = 0;
            std::vector<std::thread> senders;
            for (int t = 0; t < kThreads; ++t)
                senders.emplace_back([&, t] {
                    for (int i = 0; i < kEach; ++i) {
                        const std::string want = std::to_string(t * 100 + i);
                        const bool sent = c.request({{"op", "exec"}, {"shell", "echo " + want}, {"pad", pad}},
                                                    [&, want](const json& r) {
                            std::lock_guard lock(m);
                            ++replies;
                            if (r.value("ok", false) &&
                                r.value("result", json::object()).value("stdout", "") == want + "\n")
                                ++good;
                            cv.notify_one();
                        });
                        if (!sent) {
                            std::lock_guard lock(m);
                            ++replies;
                            cv.notify_one();
                        }
                    }
                });
            for (auto& s : senders) s.join();
            std::unique_lock lock(m);
            cv.wait_for(lock, std::chrono::seconds(60), [&] { return replies == kThreads * kEach; });
            CHECK(replies == kThreads * kEach);
            CHECK(good == kThreads * kEach);
        }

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

    // Pty session: output, keyboard input, exit status; and hangup on close
    {
        std::string error;
        auto argv = buildConnectCommand("local", {{"ansible_connection", "local"}}, &error);
        Connection c(argv, logToStderr());
        c.start();
        CHECK(waitFor(c, ConnectionState::Connected));

        std::mutex m;
        std::condition_variable cv;
        std::string output;
        std::optional<json> exitInfo;
        PtyHandlers h;
        h.onOutput = [&](std::string bytes) {
            std::lock_guard lock(m);
            output += bytes;
            cv.notify_all();
        };
        h.onExit = [&](const json& e) {
            std::lock_guard lock(m);
            exitInfo = e;
            cv.notify_all();
        };
        const auto sid = c.openPty("tty >/dev/null && echo is-a-tty; stty size; read x; echo got:$x; exit 4",
                                   30, 100, std::move(h));
        CHECK(sid > 0);
        {
            std::unique_lock lock(m);
            cv.wait_for(lock, std::chrono::seconds(10),
                        [&] { return output.find("30 100") != std::string::npos; });
        }
        c.ptyInput(sid, "abc\r");
        {
            std::unique_lock lock(m);
            cv.wait_for(lock, std::chrono::seconds(10), [&] { return exitInfo.has_value(); });
            CHECK(output.find("is-a-tty") != std::string::npos);
            CHECK(output.find("30 100") != std::string::npos);
            CHECK(output.find("got:abc") != std::string::npos);
            CHECK(exitInfo && exitInfo->value("rc", -1) == 4);
        }

        std::optional<json> hupExit;
        PtyHandlers h2;
        h2.onExit = [&](const json& e) {
            std::lock_guard lock(m);
            hupExit = e;
            cv.notify_all();
        };
        const auto sid2 = c.openPty("sleep 30", 24, 80, std::move(h2));
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        c.ptyClose(sid2);
        {
            std::unique_lock lock(m);
            cv.wait_for(lock, std::chrono::seconds(10), [&] { return hupExit.has_value(); });
            CHECK(hupExit && hupExit->value("signal", 0) == SIGHUP);
        }
    }

    // No usable interpreter -> clear failure
    {
        Connection c({"/bin/sh", "-c", bootstrapScript({"magshell-no-such-python"})}, {});
        c.start();
        CHECK(waitFor(c, ConnectionState::Failed));
        CHECK(c.detail().find("Python") != std::string::npos);
    }

    // authorized_keys: read, then comment out lines atomically
    {
        const auto dir = std::filesystem::absolute(argv0[0]).parent_path() / "keys-test";
        std::filesystem::remove_all(dir);
        std::filesystem::create_directories(dir);
        const auto file = dir / "authorized_keys";
        const std::string ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        const std::string other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKD";
        const std::string original = "# mine\n" + ed + " alice\r\n" + other + " bob\n" +
                                     "no-pty " + ed + " alice again\n";
        std::ofstream(file, std::ios::binary) << original;
        std::filesystem::permissions(file, std::filesystem::perms::owner_read |
                                               std::filesystem::perms::owner_write |
                                               std::filesystem::perms::group_read);

        std::string error;
        Connection c(buildConnectCommand("local", {{"ansible_connection", "local"}}, &error), logToStderr());
        c.start();
        CHECK(waitFor(c, ConnectionState::Connected));
        const auto read = roundTrip(c, {{"op", "authorized_keys"}, {"path", file.string()}});
        CHECK(read && read->value("ok", false));
        const json res = read ? read->value("result", json::object()) : json::object();
        CHECK(res.value("content", "") == original && res.value("utf8", false));
        const std::string sha = res.value("sha256", "");
        CHECK(sha.size() == 64);

        const std::string blob = ed.substr(12);
        auto comment = [&](const std::string& expect, json lines) {
            return roundTrip(c, {{"op", "authorized_keys_comment"}, {"path", file.string()},
                                 {"expect_sha256", expect}, {"prefix", "# disabled by test: "},
                                 {"lines", std::move(lines)}});
        };
        // Wrong hash (file changed since read) and wrong line content are refused untouched.
        auto r = comment(std::string(64, '0'), json::array({{{"line", 2}, {"contains", blob}}}));
        CHECK(r && !r->value("ok", true) && r->value("error", "").find("changed") != std::string::npos);
        r = comment(sha, json::array({{{"line", 3}, {"contains", blob}}}));
        CHECK(r && !r->value("ok", true) && r->value("error", "").find("no longer") != std::string::npos);
        auto slurp = [&] {
            std::ifstream in(file, std::ios::binary);
            return std::string(std::istreambuf_iterator<char>(in), {});
        };
        CHECK(slurp() == original);

        r = comment(sha, json::array({{{"line", 2}, {"contains", blob}}, {{"line", 4}, {"contains", blob}}}));
        CHECK(r && r->value("ok", false));
        CHECK(r && (*r)["result"].value("changed", 0) == 2);
        CHECK(slurp() == "# mine\n# disabled by test: " + ed + " alice\r\n" + other + " bob\n" +
                             "# disabled by test: no-pty " + ed + " alice again\n");
        const auto perms = std::filesystem::status(file).permissions();
        CHECK(perms == (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                        std::filesystem::perms::group_read));
        // No temporary files left behind.
        CHECK(std::distance(std::filesystem::directory_iterator(dir), {}) == 1);
        // The old hash no longer matches.
        r = comment(sha, json::array({{{"line", 3}, {"contains", other.substr(12)}}}));
        CHECK(r && !r->value("ok", true));

        // Appending: keys already active are skipped, a commented-out one comes back.
        auto shaOf = [&](const std::filesystem::path& p) {
            const auto rd = roundTrip(c, {{"op", "authorized_keys"}, {"path", p.string()}});
            return rd ? (*rd)["result"].value("sha256", "") : std::string();
        };
        auto append = [&](const std::filesystem::path& p, const std::string& expect, json keys) {
            return roundTrip(c, {{"op", "authorized_keys_append"}, {"path", p.string()},
                                 {"expect_sha256", expect}, {"keys", std::move(keys)}});
        };
        const std::string before = slurp();
        r = append(file, sha, json::array({{{"text", ed + " new"}, {"material", blob}}}));
        CHECK(r && !r->value("ok", true) && r->value("error", "").find("changed") != std::string::npos);
        r = append(file, shaOf(file),
                   json::array({{{"text", other + " bob again"}, {"material", other.substr(12)}},
                                {{"text", ed + " alice back"}, {"material", blob}}}));
        CHECK(r && r->value("ok", false));
        CHECK(r && (*r)["result"].value("added", 0) == 1 && (*r)["result"].value("skipped", 0) == 1);
        CHECK(slurp() == before + ed + " alice back\n");
        CHECK(std::filesystem::status(file).permissions() ==
              (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
               std::filesystem::perms::group_read));

        // A file without a final newline gets one before the new key.
        const auto noEol = dir / "no-eol";
        std::ofstream(noEol, std::ios::binary) << other << " bob";
        r = append(noEol, shaOf(noEol), json::array({{{"text", ed + " alice"}, {"material", blob}}}));
        CHECK(r && r->value("ok", false));
        {
            std::ifstream in(noEol, std::ios::binary);
            CHECK(std::string(std::istreambuf_iterator<char>(in), {}) == other + " bob\n" + ed + " alice\n");
        }

        // A missing ~/.ssh and file are created with safe permissions.
        const auto fresh = dir / "home" / ".ssh" / "authorized_keys";
        std::filesystem::create_directories(dir / "home");
        r = append(fresh, shaOf(fresh), json::array({{{"text", ed + " alice"}, {"material", blob}}}));
        CHECK(r && r->value("ok", false) && (*r)["result"].value("created", false));
        CHECK(std::filesystem::status(fresh.parent_path()).permissions() == std::filesystem::perms::owner_all);
        CHECK(std::filesystem::status(fresh).permissions() ==
              (std::filesystem::perms::owner_read | std::filesystem::perms::owner_write));
        // Multi-line text is refused.
        r = append(fresh, shaOf(fresh), json::array({{{"text", "a\nb"}, {"material", "zz"}}}));
        CHECK(r && !r->value("ok", true));
        c.disconnect();
    }

    // ssh_kexinit: reads the KEXINIT of the sshd named by SSH_CONNECTION
    {
        std::thread server;
        const int port = fakeSshd(server);
        CHECK(port > 0);
        setenv("SSH_CONNECTION", ("127.0.0.1 40000 127.0.0.1 " + std::to_string(port)).c_str(), 1);
        std::string error;
        Connection c(buildConnectCommand("local", {{"ansible_connection", "local"}}, &error), logToStderr());
        c.start();
        CHECK(waitFor(c, ConnectionState::Connected));
        checkKexinit(roundTrip(c, {{"op", "ssh_kexinit"}}), port);
        server.join();
        // Nothing listening any more
        auto r = roundTrip(c, {{"op", "ssh_kexinit"}});
        CHECK(r && !r->value("ok", true));
        c.disconnect();
        unsetenv("SSH_CONNECTION");
        Connection without(buildConnectCommand("local", {{"ansible_connection", "local"}}, &error), logToStderr());
        without.start();
        CHECK(waitFor(without, ConnectionState::Connected));
        r = roundTrip(without, {{"op", "ssh_kexinit"}});
        CHECK(r && !r->value("ok", true) && r->value("error", "").find("SSH_CONNECTION") != std::string::npos);
        without.disconnect();
    }

    // Becoming another user through sudo/su answers the password prompt once.
    {
        // fake_become (built next to this test) acts as sudo or su by name.
        const auto here = std::filesystem::absolute(argv0[0]).parent_path();
        const auto bin = here / "fake-become";
        std::filesystem::remove_all(bin);
        std::filesystem::create_directories(bin);
        for (const char* tool : {"sudo", "su"})
            std::filesystem::create_symlink(here / "fake_become", bin / tool);
        const std::string oldPath = std::getenv("PATH") ? std::getenv("PATH") : "/usr/bin:/bin";
        setenv("PATH", (bin.string() + ":" + oldPath).c_str(), 1);

        std::string detail;
        json info;
        CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail, &info) ==
              ConnectionState::Connected);
        CHECK(info.is_object() && info.value("user", "") != "");
        CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "wrong", &detail) ==
              ConnectionState::Failed);
        CHECK(detail.find("incorrect password") != std::string::npos);
        CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail) ==
              ConnectionState::Connected);
        CHECK(becomeLocal({{"ansible_become_method", "su"}}, "wrong", &detail) ==
              ConnectionState::Failed);
        CHECK(detail.find("Sorry") != std::string::npos);
        // sudo drops SSH_CONNECTION; the bootstrap passes it on as arguments.
        for (const char* method : {"sudo", "su"}) {
            std::thread server;
            const int port = fakeSshd(server);
            setenv("SSH_CONNECTION", ("127.0.0.1 40000 127.0.0.1 " + std::to_string(port)).c_str(), 1);
            BecomeOptions become;
            become.enabled = true;
            std::string error;
            Connection c(buildConnectCommand("local", {{"ansible_connection", "local"}, {"ansible_become_method", method}},
                                             &error, become),
                         logToStderr());
            c.setElevation("s3cret");
            c.start();
            CHECK(waitFor(c, ConnectionState::Connected));
            checkKexinit(roundTrip(c, {{"op", "ssh_kexinit"}}), port);
            c.disconnect();
            server.join();
            unsetenv("SSH_CONNECTION");
        }
        // Method chosen on the host: sudo on Linux.
        CHECK(becomeLocal({}, "s3cret", &detail) == ConnectionState::Connected);
        // One-time codes (PAM google-authenticator and the like) are asked of the user.
        {
            setenv("FAKE_OTP", "424242", 1);
            std::vector<std::string> prompts;
            auto give = [](std::string code) {
                return [code](const std::string&) -> std::optional<std::string> { return code; };
            };
            CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail, nullptr, give("424242"),
                              &prompts) == ConnectionState::Connected);
            CHECK(prompts == std::vector<std::string>{"Verification code:"});
            // A wrong code: sudo asks for the password again, so it fails as a rejection.
            CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail, nullptr, give("000000")) ==
                  ConnectionState::Failed);
            CHECK(detail.find("incorrect password or code") != std::string::npos);
            // Cancelled
            CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail, nullptr,
                              [](const std::string&) -> std::optional<std::string> { return std::nullopt; }) ==
                  ConnectionState::Failed);
            CHECK(detail.find("cancelled") != std::string::npos);
            // Nobody to ask: fails at once instead of timing out
            CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail) == ConnectionState::Failed);
            CHECK(detail.find("Verification code") != std::string::npos);
            // The code asked before the password
            setenv("FAKE_OTP_FIRST", "1", 1);
            prompts.clear();
            CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "s3cret", &detail, nullptr, give("424242"),
                              &prompts) == ConnectionState::Connected);
            CHECK(prompts.size() == 1);
            unsetenv("FAKE_OTP_FIRST");
            // su in a terminal: codes are asked there too
            prompts.clear();
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail, nullptr, give("424242"),
                              &prompts, std::chrono::milliseconds(20000)) == ConnectionState::Connected);
            CHECK(prompts == std::vector<std::string>{"Verification code:"});
            unsetenv("FAKE_OTP");
        }
        // su runs in a terminal (FreeBSD's reads until end of input without one),
        // and the superuser agent is tunnelled through it.
        {
            setenv("FAKE_SU_EOF", "1", 1);
            json info;
            std::vector<std::string> logs;
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail, &info, {}, nullptr,
                              std::chrono::milliseconds(20000), &logs) == ConnectionState::Connected);
            if (!detail.empty()) std::cerr << "  detail: " << detail << "\n";
            CHECK(info.is_object() && info.value("python", "").rfind("3.", 0) == 0);
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "wrong", &detail, nullptr, {}, nullptr,
                              std::chrono::milliseconds(20000)) == ConnectionState::Failed);
            CHECK(detail.find("incorrect password") != std::string::npos && detail.find("Sorry") != std::string::npos);
            unsetenv("FAKE_SU_EOF");
            // Real traffic through the tunnel: a large command output, and a pty
            // session whose bytes include tty control characters.
            {
                VarMap vars = {{"ansible_connection", "local"}, {"ansible_become_method", "su"}};
                BecomeOptions become;
                become.enabled = true;
                std::string err;
                Connection c(buildConnectCommand("local", vars, &err, become), logToStderr());
                c.setElevation("s3cret");
                c.start();
                CHECK(waitFor(c, ConnectionState::Connected, 30));
                // 200 kB of NUL bytes: binary output through both framing layers.
                const auto big = roundTrip(c, {{"op", "exec"}, {"shell", "head -c 200000 /dev/zero"}});
                const std::string zeros = big ? big->value("result", json::object()).value("stdout", "") : "";
                CHECK(zeros.size() == 200000 && zeros.find_first_not_of('\0') == std::string::npos);

                std::mutex m;
                std::condition_variable cv;
                std::string output;
                bool exited = false;
                PtyHandlers h;
                h.onOutput = [&](std::string bytes) {
                    std::lock_guard lock(m);
                    output += bytes;
                    cv.notify_all();
                };
                h.onExit = [&](const json&) {
                    std::lock_guard lock(m);
                    exited = true;
                    cv.notify_all();
                };
                // cat echoes back what it reads; ^C, ^D, ^S, ^Z would mean something to a cooked tty.
                // Typed only once the terminal is raw: before that, ^C would end cat.
                const std::int64_t sid = c.openPty("stty raw -echo; echo READY; cat", 24, 80, h);
                CHECK(sid > 0);
                {
                    std::unique_lock lock(m);
                    cv.wait_for(lock, std::chrono::seconds(10), [&] { return output.find("READY") != std::string::npos; });
                }
                const std::string payload = std::string("a\x03" "b\x04" "c\x13" "d\x1a" "e") + "-end";
                c.ptyInput(sid, payload);
                {
                    std::unique_lock lock(m);
                    cv.wait_for(lock, std::chrono::seconds(10), [&] { return output.find("-end") != std::string::npos; });
                    CHECK(output.find(payload) != std::string::npos);
                }
                c.ptyClose(sid);
                c.disconnect();
            }
            // An su that echoes what is typed: the password still never reaches the log.
            setenv("FAKE_SU_ECHO", "1", 1);
            logs.clear();
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail, nullptr, {}, nullptr,
                              std::chrono::milliseconds(20000), &logs) == ConnectionState::Connected);
            CHECK(std::none_of(logs.begin(), logs.end(),
                               [](const std::string& l) { return l.find("s3cret") != std::string::npos; }));
            unsetenv("FAKE_SU_ECHO");
            // su that doesn't ask at all
            setenv("FAKE_SU_NOASK", "1", 1);
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail, nullptr, {}, nullptr,
                              std::chrono::milliseconds(20000)) == ConnectionState::Connected);
            unsetenv("FAKE_SU_NOASK");
        }
        // su that hangs after the password: the timeout says where, and what it printed.
        {
            setenv("FAKE_SU_HANG", "Last login: \x01 tty", 1);
            CHECK(becomeLocal({{"ansible_become_method", "su"}}, "s3cret", &detail, nullptr, {}, nullptr,
                              std::chrono::milliseconds(8000)) == ConnectionState::Failed);
            CHECK(detail.find("timed out") != std::string::npos);
            CHECK(detail.find("the password was sent to su") != std::string::npos);
            CHECK(detail.find("terminal \"Last login: \\x01 tty\"") != std::string::npos);
            if (detail.find("Last login") == std::string::npos) std::cerr << "  detail: " << detail << "\n";
            unsetenv("FAKE_SU_HANG");
        }
        // No prompt at all (NOPASSWD): the agent starts right away.
        setenv("FAKE_NOPASSWD", "1", 1);
        CHECK(becomeLocal({{"ansible_become_method", "sudo"}}, "", &detail) ==
              ConnectionState::Connected);
        unsetenv("FAKE_NOPASSWD");
        setenv("PATH", oldPath.c_str(), 1);

        CHECK(becomeLocal({{"ansible_become_method", "doas"}}, "x", &detail) ==
              ConnectionState::Failed);
        CHECK(detail.find("become method") != std::string::npos);
        CHECK(becomeLocal({{"ansible_become_user", "x;y"}}, "x", &detail) ==
              ConnectionState::Failed);
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
