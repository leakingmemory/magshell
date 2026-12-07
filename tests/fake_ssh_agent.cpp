// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Stand-in for `ssh-agent -D -a SOCKET` in the tests. It
//  - holds FAKE_AGENT_KEYS (default 0) made-up ed25519 identities, plus the
//    public keys in FAKE_AGENT_HEX, and lists them;
//  - keeps the public part of identities added with SSH_AGENTC_ADD_IDENTITY;
//  - accepts PKCS#11 providers (SSH_AGENTC_ADD_SMARTCARD_KEY, PIN checked
//    against FAKE_AGENT_PIN if set) as an identity commented card:<provider>,
//    and removes them again;
//  - answers signing requests after FAKE_AGENT_SIGN_MS with a "signature"
//    naming how many were in progress at once (connections are concurrent);
//  - reports FAKE_AGENT_REPORT_ENV's value as an identity comment;
//  - removes its socket on SIGTERM.
#include <atomic>
#include <chrono>
#include <csignal>
#include <mutex>
#include <thread>
#include <cstdint>
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <utility>
#include <vector>

static const char* g_socket = nullptr;

static void onTerm(int) {
    if (g_socket) unlink(g_socket);
    _exit(0);
}

static bool readAll(int fd, char* buf, std::size_t n) {
    for (std::size_t got = 0; got < n;) {
        const ssize_t k = read(fd, buf + got, n - got);
        if (k <= 0) return false;
        got += static_cast<std::size_t>(k);
    }
    return true;
}

static std::string u32(std::uint32_t n) {
    return {char(n >> 24), char((n >> 16) & 0xff), char((n >> 8) & 0xff), char(n & 0xff)};
}
static std::string wire(const std::string& s) { return u32(static_cast<std::uint32_t>(s.size())) + s; }

static bool take(const std::string& d, std::size_t& pos, std::string& out) {
    if (pos + 4 > d.size()) return false;
    const std::uint32_t n = (std::uint32_t(std::uint8_t(d[pos])) << 24) | (std::uint32_t(std::uint8_t(d[pos + 1])) << 16) |
                            (std::uint32_t(std::uint8_t(d[pos + 2])) << 8) | std::uint8_t(d[pos + 3]);
    pos += 4;
    if (n > d.size() - pos) return false;
    out = d.substr(pos, n);
    pos += n;
    return true;
}

static std::mutex g_mutex;
static std::vector<std::pair<std::string, std::string>> g_ids;  // blob, comment
static std::atomic<int> g_signing{0};
static int g_signMs = 0;

static void serve(int c) {
    char header[4];
    while (readAll(c, header, 4)) {
        const std::uint32_t len = (std::uint32_t(std::uint8_t(header[0])) << 24) |
                                  (std::uint32_t(std::uint8_t(header[1])) << 16) |
                                  (std::uint32_t(std::uint8_t(header[2])) << 8) | std::uint8_t(header[3]);
        std::string msg(len, '\0');
        if (len == 0 || !readAll(c, msg.data(), len)) break;
        std::string reply;
        if (msg[0] == 11) {  // REQUEST_IDENTITIES
            std::lock_guard lock(g_mutex);
            reply = std::string(1, char(12)) + u32(static_cast<std::uint32_t>(g_ids.size()));
            for (const auto& [blob, comment] : g_ids) reply += wire(blob) + wire(comment);
        } else if (msg[0] == 13) {  // SIGN_REQUEST
            const int now = ++g_signing;
            std::this_thread::sleep_for(std::chrono::milliseconds(g_signMs));
            const int peak = std::max(now, g_signing.load());
            --g_signing;
            reply = std::string(1, char(14)) + wire("concurrent=" + std::to_string(peak));
        } else if (msg[0] == 20 || msg[0] == 26 || msg[0] == 21) {  // ADD/REMOVE_SMARTCARD_KEY: reader, pin
            std::size_t pos = 1;
            std::string reader, pin;
            const char* want = std::getenv("FAKE_AGENT_PIN");
            if (!take(msg, pos, reader) || !take(msg, pos, pin) || (msg[0] != 21 && want && pin != want)) {
                reply = std::string(1, char(5));
            } else {
                std::lock_guard lock(g_mutex);
                const std::string comment = "card:" + reader;
                if (msg[0] == 21) {
                    std::erase_if(g_ids, [&](const auto& id) { return id.second == comment; });
                } else {
                    g_ids.emplace_back(wire("ssh-rsa") + wire("card-key"), comment);
                }
                reply = std::string(1, char(6));
            }
        } else if (msg[0] == 17 || msg[0] == 25) {  // ADD_IDENTITY: type, then key fields
            std::size_t pos = 1;
            std::string type, pub, priv, comment;
            std::lock_guard lock(g_mutex);
            if (take(msg, pos, type) && type == "ssh-ed25519" && take(msg, pos, pub) && take(msg, pos, priv) &&
                take(msg, pos, comment))
                g_ids.emplace_back(wire(type) + wire(pub), comment);
            else
                g_ids.emplace_back(wire(type), "unparsed");
            reply = std::string(1, char(6));  // SUCCESS
        } else {
            reply = std::string(1, char(5));  // FAILURE
        }
        const std::string out = u32(static_cast<std::uint32_t>(reply.size())) + reply;
        if (write(c, out.data(), out.size()) < 0) break;
    }
    close(c);
}

int main(int argc, char** argv) {
    // -D -a <socket> [-P <allowlist>] (magshell adds -P inside Flatpak)
    if ((argc != 4 && !(argc == 6 && !std::strcmp(argv[4], "-P"))) || std::strcmp(argv[1], "-D") ||
        std::strcmp(argv[2], "-a"))
        return 2;
    g_socket = argv[3];
    std::signal(SIGTERM, onTerm);
    auto& ids = g_ids;
    if (const char* ms = std::getenv("FAKE_AGENT_SIGN_MS")) g_signMs = std::atoi(ms);
    const int initial = std::getenv("FAKE_AGENT_KEYS") ? std::atoi(std::getenv("FAKE_AGENT_KEYS")) : 0;
    for (int i = 0; i < initial; ++i)
        ids.emplace_back(wire("ssh-ed25519") + wire(std::string(32, char('A' + i))), "fake" + std::to_string(i));

    // FAKE_AGENT_REPORT_ENV=NAME: an identity whose comment is NAME=<value in our environment>.
    if (const char* name = std::getenv("FAKE_AGENT_REPORT_ENV")) {
        const char* value = std::getenv(name);
        ids.emplace_back(wire("ssh-ed25519") + wire(std::string(32, 'e')),
                         std::string(name) + "=" + (value ? value : "(unset)"));
    }
    // FAKE_AGENT_HEX: comma-separated hex public key blobs to hold from the start.
    if (const char* hex = std::getenv("FAKE_AGENT_HEX")) {
        std::string blob;
        for (const char* p = hex;; ++p) {
            if (*p == ',' || *p == '\0') {
                if (!blob.empty()) ids.emplace_back(blob, "preloaded");
                blob.clear();
                if (*p == '\0') break;
            } else if (p[1] && p[1] != ',') {
                blob += static_cast<char>(std::stoi(std::string(p, 2), nullptr, 16));
                ++p;
            }
        }
    }

    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, g_socket, sizeof addr.sun_path - 1);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(fd, 8) != 0) return 1;
    for (;;) {
        const int c = accept(fd, nullptr, nullptr);
        if (c >= 0) std::thread(serve, c).detach();
    }
}
