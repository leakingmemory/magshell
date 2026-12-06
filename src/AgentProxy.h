// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace magshell {

// An ssh-agent proxy: listens on its own socket and forwards each client
// connection to the real ("upstream") agent, but lets only one signing
// request (SSH2_AGENTC_SIGN_REQUEST) be in progress at a time across all
// clients. Hardware keys such as a YubiKey can't sign concurrently, and a
// group connect would otherwise ask them to. Everything else passes through
// unchanged; each client gets its own upstream connection.
class AgentProxy {
public:
    AgentProxy() = default;
    ~AgentProxy();
    AgentProxy(const AgentProxy&) = delete;
    AgentProxy& operator=(const AgentProxy&) = delete;

    // Listens on a socket in a new 0700 directory under `baseDir`.
    bool start(const std::string& baseDir, const std::string& upstream, std::string* error);
    void stop();

    // Where new client connections are forwarded; existing ones keep theirs.
    void setUpstream(const std::string& upstream);
    std::string upstream() const;
    const std::string& socketPath() const { return socket_; }
    bool running() const { return running_; }

private:
    void acceptLoop();
    // `client` is a socket (POSIX) or pipe HANDLE (Windows).
    void serve(std::intptr_t client, std::uint64_t id);
    void reapFinished();

    std::atomic<bool> running_{false};
    int listenFd_ = -1;            // POSIX: the listening socket
    void* stopEvent_ = nullptr;    // Windows: signalled by stop() to wake every wait
    std::string dir_;
    std::string socket_;
    std::atomic<bool> stopping_{false};
    std::thread acceptThread_;

    mutable std::mutex upstreamMutex_;
    std::string upstream_;

    std::mutex signMutex_;  // held while one signing request is with the agent

    std::mutex clientsMutex_;  // guards the three below
    std::map<std::uint64_t, std::thread> clients_;
    std::map<std::uint64_t, std::vector<std::intptr_t>> clientFds_;  // POSIX: to unblock them on stop()
    std::vector<std::uint64_t> finished_;
    std::uint64_t nextClient_ = 1;
};

}  // namespace magshell
