#pragma once

#include <chrono>
#include <string>
#include <sys/types.h>

namespace magshell {

struct AgentStatus {
    bool reachable = false;
    int keys = -1;      // identities the agent holds, once reachable
    std::string error;  // why it isn't reachable
};

// Asks the agent at `socketPath` how many identities it holds
// (SSH_AGENTC_REQUEST_IDENTITIES), so a stale socket or something that isn't
// an agent counts as unreachable.
AgentStatus probeAgent(const std::string& socketPath,
                       std::chrono::milliseconds timeout = std::chrono::seconds(2));

// An ssh-agent of our own, for when the session has none. It runs in the
// foreground (-D) as our child with its socket in a private directory, dies
// with us (even if we crash, on Linux), and is stopped and cleaned up on
// destruction.
class SshAgentProcess {
public:
    SshAgentProcess() = default;
    ~SshAgentProcess();
    SshAgentProcess(const SshAgentProcess&) = delete;
    SshAgentProcess& operator=(const SshAgentProcess&) = delete;

    // Starts `program` (normally "ssh-agent") with its socket in a new 0700
    // directory under `baseDir`, and waits until it answers. Returns false
    // with `error` set if it couldn't.
    bool start(const std::string& program, const std::string& baseDir, std::string* error,
               std::chrono::milliseconds timeout = std::chrono::seconds(5));
    void stop();

    bool running() const { return pid_ > 0; }
    pid_t pid() const { return pid_; }
    const std::string& socketPath() const { return socket_; }

private:
    pid_t pid_ = -1;
    std::string dir_;
    std::string socket_;
};

// Where our agent's socket directory goes: $XDG_RUNTIME_DIR, else $TMPDIR, else /tmp.
std::string agentBaseDir();

}  // namespace magshell
