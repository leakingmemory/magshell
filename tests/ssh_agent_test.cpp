// Probing an ssh agent, and starting and stopping our own (with a fake ssh-agent).
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "AuthorizedKeys.h"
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

    // Scanning a key directory
    {
        const fs::path d = base / "dotssh";
        fs::create_directories(d);
        auto put = [&](const std::string& name, const std::string& text) { std::ofstream(d / name) << text; };
        put("id_ed25519", kEncrypted);
        put("id_ed25519.pub", std::string(kEncryptedPub) + " me@laptop\n");
        put("old_rsa", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n");
        put("known_hosts", "host ssh-ed25519 AAAA\n");
        put("config", "Host *\n");
        put("mismatch", kEncrypted);
        put("mismatch.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKD other\n");
        const auto keys = scanPrivateKeys(d.string());
        CHECK(keys.size() == 3);
        if (keys.size() == 3) {
            CHECK(keys[0].name == "id_ed25519" && keys[0].comment == "me@laptop" && keys[0].info.encrypted);
            CHECK(keys[0].publicBlob == parseAuthorizedKeyLine(kEncryptedPub)->material);
            CHECK(keys[1].name == "mismatch" && keys[1].comment.empty());  // .pub of another key
            CHECK(keys[2].name == "old_rsa" && keys[2].publicBlob.empty() && !keys[2].info.encrypted);
        }
        CHECK(scanPrivateKeys((base / "missing").string()).empty());
        fs::remove_all(d);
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
