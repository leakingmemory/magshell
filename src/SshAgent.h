// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <sys/types.h>
#include <vector>

#include "AgentProxy.h"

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

struct AgentIdentity {
    std::string blob;  // the public key, wire format
    std::string comment;
};
// The identities the agent holds, or nullopt (with `error`) if it can't be asked.
std::optional<std::vector<AgentIdentity>> listAgentIdentities(
    const std::string& socketPath, std::string* error = nullptr,
    std::chrono::milliseconds timeout = std::chrono::seconds(2));

// What can be learned about a private key file without its passphrase.
struct PrivateKeyInfo {
    std::string format;      // "openssh", "pem" (legacy RSA/EC/DSA) or "pkcs8"
    bool encrypted = false;  // needs a passphrase
    std::string publicBlob;  // wire-format public key, if the file reveals it (OpenSSH format does)
};
// Recognises a private key from the file's text; nullopt if it isn't one.
std::optional<PrivateKeyInfo> inspectPrivateKey(const std::string& text);
// The key type named inside a wire-format public key ("ssh-ed25519", ...).
std::string keyBlobType(const std::string& blob);

// A private key file found in a directory (normally ~/.ssh).
struct LocalPrivateKey {
    std::string path;
    std::string name;        // file name
    PrivateKeyInfo info;
    std::string publicBlob;  // from the file itself or its .pub; empty if unknown
    std::string comment;     // from the .pub, if there is one
};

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
    // `env` is added to (or replaces) our environment for the agent.
    bool start(const std::string& program, const std::string& baseDir, std::string* error,
               std::chrono::milliseconds timeout = std::chrono::seconds(5),
               const std::map<std::string, std::string>& env = {});
    void stop();

    bool running() const { return pid_ > 0; }
    pid_t pid() const { return pid_; }
    const std::string& socketPath() const { return socket_; }

private:
    pid_t pid_ = -1;
    std::string dir_;
    std::string socket_;
};

// Which agent magshell's ssh connections use, through SSH_AUTH_SOCK and
// SSH_AGENT_PID in our environment: the one the session had when we
// started, or a private one of our own.
class AgentSession {
public:
    // `program` runs as the private agent (normally "ssh-agent").
    explicit AgentSession(std::string program = "ssh-agent");

    // At startup: keep the session's agent if it answers, otherwise start a
    // private one. Returns what happened, for the log.
    std::string ensure();
    // Switches to a new, empty private agent. False (with `error`) if it
    // couldn't start; the current agent stays in use then.
    bool startPrivate(std::string* error);
    // Stops the private agent and goes back to the session's. False (with
    // `error`) if there is no session agent to go back to.
    bool returnToSession(std::string* error);

    bool usingPrivate() const { return own_ && own_->running(); }
    // Whether the session had an agent we could go back to.
    bool hasSessionAgent() const { return !sessionSock_.empty(); }
    // The real agent in use (behind the proxy, if there is one).
    std::string socketPath() const { return upstream_; }
    // Extra environment for private agents started from now on.
    void setAgentEnvironment(std::map<std::string, std::string> env) { agentEnv_ = std::move(env); }

    // Put an AgentProxy in front of whichever agent is in use, so it gets one
    // signing request at a time; SSH_AUTH_SOCK then names the proxy. Call
    // before ensure().
    void setSerializeSigning(bool on) { serialize_ = on; }
    bool serializingSigning() const { return proxy_ && proxy_->running(); }
    std::string proxyError() const { return proxyError_; }

private:
    void use(const std::string& upstream);

    std::string program_;
    std::string sessionSock_;  // SSH_AUTH_SOCK of a session agent that answered at startup
    std::optional<std::string> sessionPid_;  // its SSH_AGENT_PID, if set
    std::unique_ptr<SshAgentProcess> own_;
    std::map<std::string, std::string> agentEnv_;
    std::string upstream_;  // the real agent's socket
    bool serialize_ = false;
    std::unique_ptr<AgentProxy> proxy_;
    std::string proxyError_;
};

// The environment that makes ssh, ssh-add and ssh-agent ask through magshell
// (SSH_ASKPASS in its askpass mode) for passphrases, security-key PINs and
// "touch your key" notices, since they have no terminal. Empty if magshell's
// own path can't be found.
std::map<std::string, std::string> askpassEnvironment();

// PKCS#11 modules (smart cards, YubiKey PIV, TPM2) that `ssh-add -s` can load,
// found in the usual library directories under `root` ("" for the real
// system): */pkcs11/*.so and a few well-known module names. Sorted, no duplicates.
std::vector<std::string> findPkcs11Providers(const std::string& root = {});

// Where our agent's socket directory goes: $XDG_RUNTIME_DIR, else $TMPDIR, else /tmp.
std::string agentBaseDir();

// Creates a new private (0700) directory named <prefix>XXXXXX for an agent
// socket: in `baseDir` if possible, otherwise in the first of
// $XDG_RUNTIME_DIR, $TMPDIR, the system temp directory and /tmp where that
// works (a confined process may be denied some of them) and leaves room for
// "/agent.sock" within a Unix socket path. Returns "" (with `error`) if none does.
std::string makePrivateDirectory(const std::string& baseDir, const std::string& prefix, std::string* error);

}  // namespace magshell
