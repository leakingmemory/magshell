// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "ChildProcess.h"
#include "Inventory.h"

namespace magshell {

enum class ConnectionState { Disconnected, Connecting, Connected, Failed };

const char* toString(ConnectionState state);

// Handlers for one pty session; invoked from the connection's reader thread.
struct PtyHandlers {
    std::function<void(std::string bytes)> onOutput;
    // {"rc": n} or {"signal": n} when the program ends, {"error": "..."} if it
    // could not start or the connection went away.
    std::function<void(const nlohmann::json& exit)> onExit;
};

// Callbacks are invoked from the connection's reader thread.
struct ConnectionCallbacks {
    std::function<void()> onStateChanged;
    std::function<void(const std::string& line)> onLog;  // ssh stderr and diagnostics
    // While becoming another user, sudo/su (PAM) asked for something besides
    // the password, e.g. "Verification code:" for a one-time code. Answer with
    // Connection::answerPrompt() or cancelPrompt(); until then the start-up
    // timeout is paused. Without this callback such a prompt fails the connection.
    std::function<void(const std::string& prompt)> onPrompt;
};

// One remote agent session: spawns the transport command (normally ssh),
// streams the Python agent into it and exchanges JSON messages.
class Connection {
public:
    using Reply = std::function<void(const nlohmann::json& reply)>;

    Connection(std::vector<std::string> argv, ConnectionCallbacks callbacks);
    ~Connection();
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    void start();
    // Closes the agent's stdin so it exits; forcibly terminates after a grace period.
    void disconnect();

    // Sends a request; `onReply` is called (on the reader thread) with the agent's
    // reply, or with {"ok": false, "error": ...} if the connection drops first.
    // Returns false if not connected.
    bool request(nlohmann::json req, Reply onReply);

    // Starts `command` (or the user's login shell if empty) on a new
    // pseudo-terminal on the host. Returns the session id, or 0 if not connected.
    std::int64_t openPty(const std::string& command, int rows, int cols, PtyHandlers handlers);
    void ptyInput(std::int64_t session, const std::string& bytes);
    void ptyResize(std::int64_t session, int rows, int cols);
    // Hangs up the session (SIGHUP, then SIGKILL after 5 s on the host).
    void ptyClose(std::int64_t session);

    ConnectionState state() const;
    std::string detail() const;    // failure reason, if any
    nlohmann::json info() const;   // system info from the agent's hello
    // Round-trip time of the most recent keepalive ping, once one has completed.
    std::optional<std::chrono::milliseconds> latency() const;

    // While connected, the agent is pinged every `interval`; if a ping goes
    // unanswered for `timeout` the connection is torn down as failed.
    // onStateChanged also fires after each successful ping (latency update).
    // Call before start(). Defaults: 15 s / 120 s.
    void setKeepalive(std::chrono::milliseconds interval, std::chrono::milliseconds timeout);
    // How long the agent may take to report in (default 150 s). Call before start().
    void setStartupTimeout(std::chrono::milliseconds timeout) { startupTimeout_ = timeout; }

    // For a command built with become.enabled: answers the first "Password:"
    // prompt (from sudo/su) with `password` and sends the agent only once the
    // elevated interpreter reports in. A second prompt fails the connection as
    // an incorrect password. The password is wiped once it is no longer needed.
    // Call before start().
    void setElevation(std::string password);
    // Answers (or refuses) the prompt reported through onPrompt. Thread-safe.
    void answerPrompt(std::string answer);
    void cancelPrompt();

    // Variables added to (or replacing) ours in the transport's environment,
    // e.g. SSH_ASKPASS for security-key PIN prompts. Call before start().
    void setEnvironment(std::map<std::string, std::string> vars) { extraEnv_ = std::move(vars); }

private:
    void run();
    bool keepalive();  // returns true if the agent is unresponsive
    void notify();
    void handleStdoutLine(const std::string& line);
    void setState(ConnectionState state, std::string detail = {});
    void log(const std::string& line);
    bool writeAll(const std::string& data);  // to the agent: raw, or framed through the su tunnel
    bool writeRaw(const std::string& data);  // to the transport as it is (queued for the writer)
    void writerLoop();
    void terminateProcess();
    void sendAgent();
    void wipePassword();
    void failPending(const std::string& error);
    void safeCall(const std::function<void()>& fn);
    void failSessions(const std::string& error);
    bool notifyAgent(const nlohmann::json& msg);  // request without a reply

    std::vector<std::string> argv_;
    ConnectionCallbacks callbacks_;

    mutable std::mutex mutex_;  // guards everything below except the fds/thread
    ConnectionState state_ = ConnectionState::Disconnected;
    std::string detail_;
    std::string failReason_;
    nlohmann::json info_;
    std::map<std::int64_t, Reply> pending_;
    std::int64_t nextId_ = 1;
    std::map<std::int64_t, PtyHandlers> sessions_;
    std::int64_t nextSession_ = 1;
    bool exited_ = false;  // the transport has been waited for; don't signal it any more
    bool disconnectRequested_ = false;
    std::chrono::steady_clock::time_point disconnectAt_;
    std::chrono::milliseconds pingInterval_{15000};
    std::chrono::milliseconds pingTimeout_{120000};
    std::chrono::milliseconds startupTimeout_{150000};  // must exceed ssh's ConnectTimeout
    std::chrono::steady_clock::time_point pingSentAt_;  // epoch => ping right after hello
    bool pingOutstanding_ = false;
    std::optional<std::chrono::milliseconds> latency_;
    std::map<std::string, std::string> extraEnv_;
    bool promptPending_ = false;               // onPrompt was called, no answer yet
    std::optional<std::string> promptAnswer_;  // set by answerPrompt, taken by run()
    bool promptCancelled_ = false;
    bool elevate_ = false;
    std::string password_;

    std::unique_ptr<ChildProcess> child_;  // the transport (normally ssh); set in start()
    // su tunnel: once up, writeAll() frames everything into this pty session
    // of the first agent (see kBecomeSuMarker in Connection.cpp).
    std::atomic<bool> tunnelActive_{false};
    std::int64_t tunnelSession_ = 0;
    std::mutex tunnelWriteMutex_;
    std::thread reader_;
    // Everything for the transport's stdin goes through this queue, in order,
    // and the writer thread does the (possibly long) blocking writes, so no
    // caller (the GUI thread least of all) waits for a slow link.
    std::thread writer_;
    std::mutex writeQueueMutex_;
    std::condition_variable writeQueueCv_;
    std::deque<std::string> writeQueue_;
    bool writeClose_ = false;  // close stdin once the queue is written
    bool writerStop_ = false;
    std::atomic<bool> writeFailed_{false};
    std::atomic<bool> silent_{false};  // set during destruction: no more callbacks
};

// One line of the su tunnel's output (see agent/tty_glue.py): 'O' or 'E' and
// the decoded bytes, or nullopt if it isn't a frame. Control characters the
// terminal adds anywhere in it are ignored (and returned in `dropped`).
std::optional<std::pair<char, std::string>> parseTtyFrame(std::string line, std::string* dropped = nullptr);

// Running the agent as another user (normally root), like Ansible's "become".
struct BecomeOptions {
    bool enabled = false;
    // "sudo", "su", or empty to choose on the host: su on FreeBSD, sudo elsewhere.
    // Overridden by the host's ansible_become_method.
    std::string method;
    std::string user = "root";  // overridden by ansible_become_user
};

// Python interpreters probed on the remote side, in order, after any
// ansible_python_interpreter. Covers Gentoo/Ubuntu (python3) and FreeBSD
// (/usr/local/bin/python3.X, often without a plain python3).
const std::vector<std::string>& defaultInterpreters();

// The POSIX sh script that finds a Python >= 3.6 and starts the agent loader,
// through sudo/su if `become` is enabled (method and user must already be validated).
// Contains no single quotes, '!' or newlines, so it survives csh/tcsh login shells.
std::string bootstrapScript(const std::vector<std::string>& interpreters,
                            const BecomeOptions& become = {});

// Builds the argv used to reach `host` from its (effective) Ansible variables:
// ansible_host, ansible_user, ansible_port, ansible_ssh_private_key_file,
// ansible_ssh_common_args, ansible_ssh_extra_args, ansible_ssh_executable,
// ansible_python_interpreter and ansible_connection (ssh or local), plus
// ansible_become_method/ansible_become_user when `become.enabled`.
// Returns an empty vector and sets `error` if the host can't be reached this way.
std::vector<std::string> buildConnectCommand(const std::string& host, const VarMap& vars,
                                             std::string* error, BecomeOptions become = {});

}  // namespace magshell
