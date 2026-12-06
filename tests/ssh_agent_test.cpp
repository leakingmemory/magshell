// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Probing an ssh agent, and starting and stopping our own (with a fake ssh-agent).
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
#include <vector>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "AuthorizedKeys.h"
#include "AgentProxy.h"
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

// A real passphrase-protected key (passphrase "fixture"), made for this test.
static const char* kEncrypted =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAO\n"
    "UKYqyxpGTb5HWIOyKoCoAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIDac\n"
    "UhONBII6cE4L+mtANx3NnnCUh0Vmny7rDXkCszikAAAAkM5Iayc1B/xhc1ajmTO9\n"
    "vh2GGLKV1eAvrQeTUoYC6J6g4NO6PyupXr1IqTD9DFQMNcmZT99ffAegEV8OYbmr\n"
    "M6PCZXsexdp1qQHhl5/GCdfvKAItZMMdiKAfNUqjkDDRfplU0mQV++KCYRGaM77s\n"
    "UpM0TgGWlkgSDIuZ0XTPaDuCREisGfixpX5lglkfvsmvFQ==\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
static const char* kEncryptedPub =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDacUhONBII6cE4L+mtANx3NnnCUh0Vmny7rDXkCszik";

// Sends one signing request on a new connection to `sock`; returns the
// fake agent's answer ("concurrent=N"), or "" on failure.
static std::string signOnce(const std::string& sock) {
    const int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock.c_str(), sizeof addr.sun_path - 1);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0) {
        close(fd);
        return "";
    }
    auto w = [](const std::string& x) {
        const auto n = static_cast<std::uint32_t>(x.size());
        return std::string{char(n >> 24), char((n >> 16) & 0xff), char((n >> 8) & 0xff), char(n & 0xff)} + x;
    };
    const std::string body = std::string(1, char(13)) + w("key") + w("data") + std::string(4, '\0');
    const std::string msg = w(body);
    std::string reply;
    if (send(fd, msg.data(), msg.size(), MSG_NOSIGNAL) == static_cast<ssize_t>(msg.size())) {
        char buf[512];
        ssize_t n;
        while ((n = read(fd, buf, sizeof buf)) > 0) {
            reply.append(buf, static_cast<std::size_t>(n));
            if (reply.size() >= 4) {
                const std::uint32_t len = (std::uint32_t(std::uint8_t(reply[0])) << 24) |
                                          (std::uint32_t(std::uint8_t(reply[1])) << 16) |
                                          (std::uint32_t(std::uint8_t(reply[2])) << 8) | std::uint8_t(reply[3]);
                if (reply.size() >= 4 + len) break;
            }
        }
    }
    close(fd);
    if (reply.size() < 9 || reply[4] != char(14)) return "";
    return reply.substr(9);
}

// Runs `n` signing requests at once against `sock`; returns the highest
// concurrency the agent saw, or -1 if any failed.
static int concurrentSigns(const std::string& sock, int n) {
    std::vector<std::string> answers(static_cast<std::size_t>(n));
    std::vector<std::thread> threads;
    for (int i = 0; i < n; ++i)
        threads.emplace_back([&, i] { answers[static_cast<std::size_t>(i)] = signOnce(sock); });
    for (auto& t : threads) t.join();
    int peak = 0;
    for (const auto& a : answers) {
        if (a.rfind("concurrent=", 0) != 0) return -1;
        peak = std::max(peak, std::stoi(a.substr(11)));
    }
    return peak;
}

int main(int, char** argv0) {
    // Private key files, without their passphrases
    {
        const auto info = inspectPrivateKey(kEncrypted);
        const auto pub = parseAuthorizedKeyLine(kEncryptedPub);
        CHECK(info && info->format == "openssh" && info->encrypted);
        CHECK(info && pub && info->publicBlob == pub->material);
        CHECK(info && keyBlobType(info->publicBlob) == "ssh-ed25519");

        // The same layout, unencrypted (cipher "none"), with CRLF line ends
        auto w = [](const std::string& s) {
            const auto n = static_cast<std::uint32_t>(s.size());
            return std::string{char(n >> 24), char((n >> 16) & 0xff), char((n >> 8) & 0xff), char(n & 0xff)} + s;
        };
        const std::string blob = w("ssh-ed25519") + w(std::string(32, 'k'));
        const std::string raw = std::string("openssh-key-v1\0", 15) + w("none") + w("none") + w("") +
                                std::string("\0\0\0\1", 4) + w(blob) + w("private part");
        std::string b64 = base64EncodeNoPad(raw);
        while (b64.size() % 4) b64 += '=';
        const auto plain = inspectPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\r\n" + b64.substr(0, 40) + "\r\n" +
                                             b64.substr(40) + "\r\n-----END OPENSSH PRIVATE KEY-----\r\n");
        CHECK(plain && !plain->encrypted && plain->publicBlob == blob);

        const auto pem = inspectPrivateKey("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n"
                                           "DEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n");
        CHECK(pem && pem->format == "pem" && pem->encrypted && pem->publicBlob.empty());
        CHECK(inspectPrivateKey("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")->format == "pkcs8");
        CHECK(inspectPrivateKey("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
                  ->encrypted);
        CHECK(!inspectPrivateKey(kEncryptedPub));
        CHECK(!inspectPrivateKey("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"));
        CHECK(!inspectPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\nbm90IGEga2V5\n-----END OPENSSH PRIVATE KEY-----\n"));
        CHECK(!inspectPrivateKey("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn"));  // truncated
    }

    const fs::path here = fs::absolute(argv0[0]).parent_path();
    const std::string fake = (here / "fake_ssh_agent").string();
    const fs::path base = here / "agent-test";
    fs::remove_all(base);
    fs::create_directories(base);

    // Finding PKCS#11 providers
    {
        const fs::path root = base / "sysroot";
        fs::create_directories(root / "usr/lib64/pkcs11");
        fs::create_directories(root / "usr/lib/x86_64-linux-gnu/pkcs11");
        std::ofstream(root / "usr/lib64/pkcs11/libtpm2_pkcs11.so") << "";
        std::ofstream(root / "usr/lib64/pkcs11/README") << "";
        std::ofstream(root / "usr/lib64/opensc-pkcs11.so") << "";
        std::ofstream(root / "usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so") << "";
        std::ofstream(root / "usr/lib64/libssl.so") << "";
        const auto found = findPkcs11Providers(root.string());
        CHECK((found == std::vector<std::string>{"/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
                                                 "/usr/lib64/opensc-pkcs11.so",
                                                 "/usr/lib64/pkcs11/libtpm2_pkcs11.so"}));
        fs::remove_all(root);
    }
    // A private directory falls back when the preferred place isn't usable
    {
        std::string error;
        const fs::path fallback = base / "fallback";
        fs::create_directories(fallback);
        const char* oldXdg = std::getenv("XDG_RUNTIME_DIR");
        const std::string savedXdg = oldXdg ? oldXdg : "";
        setenv("XDG_RUNTIME_DIR", "/nonexistent/also-missing", 1);
        setenv("TMPDIR", fallback.c_str(), 1);
        const std::string d = makePrivateDirectory("/nonexistent/magshell-test", "magshell-test-", &error);
        if (d.empty()) std::cerr << "  " << error << "\n";
        CHECK(fs::path(d).parent_path() == fallback && fs::is_directory(d));
        if (oldXdg) setenv("XDG_RUNTIME_DIR", savedXdg.c_str(), 1);
        else unsetenv("XDG_RUNTIME_DIR");
        struct stat st {};
        CHECK(stat(d.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700);
        fs::remove(d);
        const std::string here2 = makePrivateDirectory(base.string(), "magshell-test-", &error);
        CHECK(fs::path(here2).parent_path() == base);
        fs::remove(here2);
    }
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
        std::string listError;
        const auto ids = listAgentIdentities(sock, &listError);
        CHECK(ids && ids->size() == 3);
        CHECK(ids && keyBlobType((*ids)[0].blob) == "ssh-ed25519" && (*ids)[2].comment == "fake2");
        CHECK(!listAgentIdentities((base / "nope.sock").string(), &listError) && !listError.empty());

        const pid_t pid = agent.pid();
        agent.stop();
        CHECK(!agent.running());
        CHECK(!fs::exists(sock) && !fs::exists(dir));
        CHECK(kill(pid, 0) != 0);  // reaped
        unsetenv("FAKE_AGENT_KEYS");
    }
    // Extra environment for the agent (e.g. SSH_ASKPASS for security-key prompts)
    {
        setenv("FAKE_AGENT_REPORT_ENV", "SSH_ASKPASS", 1);
        setenv("SSH_ASKPASS", "/old/askpass", 1);
        SshAgentProcess agent;
        CHECK(agent.start(fake, base.string(), nullptr, std::chrono::seconds(5), {{"SSH_ASKPASS", "/new/askpass"}}));
        const auto ids = listAgentIdentities(agent.socketPath());
        CHECK(ids && ids->size() == 1 && (*ids)[0].comment == "SSH_ASKPASS=/new/askpass");
        CHECK(std::string(std::getenv("SSH_ASKPASS")) == "/old/askpass");  // ours is untouched
        unsetenv("FAKE_AGENT_REPORT_ENV");
        unsetenv("SSH_ASKPASS");

        const auto env = askpassEnvironment();
        CHECK(env.count("SSH_ASKPASS") && fs::path(env.at("SSH_ASKPASS")).filename() == "ssh_agent_test");
        CHECK(env.count("SSH_ASKPASS_REQUIRE") && env.at("SSH_ASKPASS_REQUIRE") == "force");
        CHECK(env.count("MAGSHELL_ASKPASS") && env.at("MAGSHELL_ASKPASS") == "1");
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

    // The signing queue: one signature at a time through the proxy
    {
        setenv("FAKE_AGENT_SIGN_MS", "150", 1);
        setenv("FAKE_AGENT_KEYS", "2", 1);
        SshAgentProcess agent;
        CHECK(agent.start(fake, base.string(), nullptr));
        unsetenv("FAKE_AGENT_KEYS");
        unsetenv("FAKE_AGENT_SIGN_MS");

        // Without the proxy the agent is asked to sign concurrently...
        CHECK(concurrentSigns(agent.socketPath(), 4) > 1);

        AgentProxy proxy;
        std::string error;
        CHECK(proxy.start(base.string(), agent.socketPath(), &error));
        const std::string sock = proxy.socketPath();
        struct stat st {};
        CHECK(stat(fs::path(sock).parent_path().c_str(), &st) == 0 && (st.st_mode & 0777) == 0700);

        // ...through it, never.
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(concurrentSigns(sock, 4) == 1);
        CHECK(std::chrono::steady_clock::now() - t0 >= std::chrono::milliseconds(4 * 150 - 20));

        // Everything else passes through, and isn't held up by a signature in progress.
        const auto direct = listAgentIdentities(agent.socketPath());
        const auto proxied = listAgentIdentities(sock);
        CHECK(direct && proxied && direct->size() == 2 && proxied->size() == 2);
        CHECK(direct && proxied && (*direct)[1].blob == (*proxied)[1].blob && (*proxied)[1].comment == "fake1");
        std::thread slow([&] { signOnce(sock); });
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        const auto t1 = std::chrono::steady_clock::now();
        CHECK(probeAgent(sock).keys == 2);
        CHECK(std::chrono::steady_clock::now() - t1 < std::chrono::milliseconds(100));
        slow.join();

        // New connections follow a change of upstream
        SshAgentProcess second;
        setenv("FAKE_AGENT_KEYS", "5", 1);
        CHECK(second.start(fake, base.string(), nullptr));
        unsetenv("FAKE_AGENT_KEYS");
        proxy.setUpstream(second.socketPath());
        CHECK(probeAgent(sock).keys == 5);

        // No agent behind it: requests are refused, not hung
        proxy.setUpstream((base / "gone.sock").string());
        CHECK(!probeAgent(sock).reachable);
        CHECK(signOnce(sock).empty());

        // Stopping with a client connected (and a signature in progress) doesn't hang
        proxy.setUpstream(agent.socketPath());
        std::thread pending([&] { signOnce(sock); });
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        proxy.stop();
        pending.join();
        CHECK(!fs::exists(sock) && !fs::exists(fs::path(sock).parent_path()));
        CHECK(!probeAgent(sock).reachable);
    }
    // AgentSession with the signing queue in front
    {
        SshAgentProcess session;
        setenv("FAKE_AGENT_KEYS", "2", 1);
        CHECK(session.start(fake, base.string(), nullptr));
        unsetenv("FAKE_AGENT_KEYS");
        setenv("TMPDIR", base.c_str(), 1);
        unsetenv("XDG_RUNTIME_DIR");
        setenv("SSH_AUTH_SOCK", session.socketPath().c_str(), 1);

        AgentSession s(fake);
        s.setSerializeSigning(true);
        CHECK(s.ensure().find("one at a time") != std::string::npos);
        CHECK(s.serializingSigning());
        const std::string proxySock = std::getenv("SSH_AUTH_SOCK");
        CHECK(proxySock != session.socketPath() && s.socketPath() == session.socketPath());
        CHECK(probeAgent(proxySock).keys == 2);

        std::string error;
        CHECK(s.startPrivate(&error));
        CHECK(std::string(std::getenv("SSH_AUTH_SOCK")) == proxySock);  // still the queue
        CHECK(s.socketPath() != session.socketPath() && probeAgent(proxySock).keys == 0);
        CHECK(s.returnToSession(&error));
        CHECK(std::string(std::getenv("SSH_AUTH_SOCK")) == proxySock && probeAgent(proxySock).keys == 2);
        unsetenv("SSH_AUTH_SOCK");
    }
    // Switching between the session's agent and a private one
    {
        unsetenv("FAKE_AGENT_KEYS");
        SshAgentProcess session;  // stands in for the desktop's agent
        setenv("FAKE_AGENT_KEYS", "2", 1);
        CHECK(session.start(fake, base.string(), nullptr));
        unsetenv("FAKE_AGENT_KEYS");
        setenv("TMPDIR", base.c_str(), 1);
        unsetenv("XDG_RUNTIME_DIR");
        setenv("SSH_AUTH_SOCK", session.socketPath().c_str(), 1);
        setenv("SSH_AGENT_PID", "4242", 1);

        AgentSession s(fake);
        CHECK(s.ensure().find("session's agent (2 keys)") != std::string::npos);
        CHECK(!s.usingPrivate() && s.hasSessionAgent());
        CHECK(s.socketPath() == session.socketPath());

        std::string error;
        CHECK(s.startPrivate(&error));
        CHECK(s.usingPrivate());
        const std::string priv = s.socketPath();
        CHECK(priv != session.socketPath() && std::string(std::getenv("SSH_AGENT_PID")) != "4242");
        CHECK(probeAgent(priv).reachable && probeAgent(priv).keys == 0);  // a new, empty agent

        CHECK(s.returnToSession(&error));
        CHECK(!s.usingPrivate());
        CHECK(s.socketPath() == session.socketPath());
        CHECK(std::string(std::getenv("SSH_AGENT_PID")) == "4242");
        CHECK(!fs::exists(priv));  // the private agent is gone

        // Without SSH_AGENT_PID in the session, returning unsets ours
        unsetenv("SSH_AGENT_PID");
        AgentSession t(fake);
        t.ensure();
        CHECK(t.startPrivate(&error) && std::getenv("SSH_AGENT_PID"));
        CHECK(t.returnToSession(&error) && !std::getenv("SSH_AGENT_PID"));

        // No session agent: ensure starts a private one, and there's nothing to return to
        unsetenv("SSH_AUTH_SOCK");
        AgentSession u(fake);
        CHECK(u.ensure().find("started one") != std::string::npos);
        CHECK(u.usingPrivate() && !u.hasSessionAgent());
        CHECK(!u.returnToSession(&error) && !error.empty());
        CHECK(u.usingPrivate() && probeAgent(u.socketPath()).reachable);

        // A failing private agent leaves the current one in use
        setenv("SSH_AUTH_SOCK", session.socketPath().c_str(), 1);
        AgentSession v("/bin/false");
        v.ensure();
        CHECK(!v.startPrivate(&error) && !v.usingPrivate());
        CHECK(v.socketPath() == session.socketPath());
        unsetenv("SSH_AUTH_SOCK");
    }

    fs::remove_all(base);
    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
