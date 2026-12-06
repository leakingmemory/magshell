// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Connection.h"

#include <cctype>
#include <cstring>
#include <deque>

#include "AgentSource.h"

using nlohmann::json;
using Clock = std::chrono::steady_clock;

namespace magshell {

namespace {

constexpr const char* kNoPythonMarker = "MAGSHELL-NOPYTHON";
// Printed by the elevated loader before it reads the agent: the bytes of
// "magshell" as a number, because the loader can't contain quotes.
#define MAGSHELL_READY "7881694568245455980"
constexpr const char* kReadyMarker = MAGSHELL_READY;
constexpr auto kHelloTimeout = std::chrono::seconds(150);  // must exceed ssh ConnectTimeout
constexpr auto kDisconnectGrace = std::chrono::seconds(3);

// Stage 1: reads "<length>\n<agent source>" from stdin and runs it.
// Must not contain quotes, '$', '`', '\' or '!' (it is embedded in the bootstrap script).
constexpr const char* kStage1 =
    "import sys;n=int(sys.stdin.buffer.readline());exec(sys.stdin.buffer.read(n))";
// The same, announcing itself first: through sudo/su the agent may only be sent
// once the password prompt (if any) has been answered.
constexpr const char* kStage1Elevated =
    "import sys;print(" MAGSHELL_READY ",flush=True);"
    "n=int(sys.stdin.buffer.readline());exec(sys.stdin.buffer.read(n))";

// User names and become methods end up in the shell script unquoted.
bool isSafeWord(const std::string& s) {
    if (s.empty() || s[0] == '-') return false;
    for (const char c : s)
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '-'))
            return false;
    return true;
}

// True if the unterminated output so far looks like a password prompt
// ("Password:", "root's password: ", "[sudo] password for x:").
bool isPasswordPrompt(const std::string& pending) {
    std::size_t end = pending.size();
    while (end > 0 && (pending[end - 1] == ' ' || pending[end - 1] == '\t')) --end;
    if (end == 0 || end > 200 || pending[end - 1] != ':') return false;
    std::string lower = pending.substr(0, end);
    for (char& c : lower) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return lower.find("password") != std::string::npos;
}

bool isSafeInterpreter(const std::string& s) {
    if (s.empty() || s[0] == '-') return false;
    for (const char c : s) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '.' || c == '/' ||
              c == '+' || c == '-'))
            return false;
    }
    return true;
}

std::string lookup(const VarMap& vars, std::initializer_list<const char*> keys) {
    for (const char* k : keys) {
        if (const auto it = vars.find(k); it != vars.end() && !it->second.empty()) return it->second;
    }
    return {};
}

std::string base64Encode(const std::string& in) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((in.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 2 < in.size(); i += 3) {
        const unsigned n = (static_cast<unsigned char>(in[i]) << 16) |
                           (static_cast<unsigned char>(in[i + 1]) << 8) |
                           static_cast<unsigned char>(in[i + 2]);
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += tbl[(n >> 6) & 63];
        out += tbl[n & 63];
    }
    if (i < in.size()) {
        unsigned n = static_cast<unsigned char>(in[i]) << 16;
        if (i + 1 < in.size()) n |= static_cast<unsigned char>(in[i + 1]) << 8;
        out += tbl[(n >> 18) & 63];
        out += tbl[(n >> 12) & 63];
        out += i + 1 < in.size() ? tbl[(n >> 6) & 63] : '=';
        out += '=';
    }
    return out;
}

std::string base64Decode(const std::string& in) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::string out;
    out.reserve(in.size() / 4 * 3);
    unsigned buf = 0;
    int bits = 0;
    for (const char c : in) {
        const int v = val(c);
        if (v < 0) continue;  // padding / whitespace
        buf = (buf << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((buf >> bits) & 0xFF);
        }
    }
    return out;
}


// Something else PAM asks for while becoming another user ("Verification
// code:", "Token:", "PIN for ...?"): an unterminated line ending in ':' or '?'.
bool isOtherPrompt(const std::string& pending) {
    std::size_t end = pending.size();
    while (end > 0 && (pending[end - 1] == ' ' || pending[end - 1] == '\t')) --end;
    if (end == 0 || end > 200) return false;
    const char last = pending[end - 1];
    return last == ':' || last == '?';
}

std::string trimmedPrompt(const std::string& pending) {
    std::string p = pending;
    while (!p.empty() && (p.back() == ' ' || p.back() == '\t' || p.back() == '\r')) p.pop_back();
    const auto start = p.find_first_not_of(" \t\r\n");
    return start == std::string::npos ? std::string() : p.substr(start);
}

}  // namespace

const char* toString(ConnectionState state) {
    switch (state) {
    case ConnectionState::Disconnected: return "disconnected";
    case ConnectionState::Connecting: return "connecting";
    case ConnectionState::Connected: return "connected";
    case ConnectionState::Failed: return "failed";
    }
    return "?";
}

const std::vector<std::string>& defaultInterpreters() {
    static const std::vector<std::string> list = {
        "python3",     "python3.14", "python3.13", "python3.12", "python3.11",
        "python3.10",  "python3.9",  "python3.8",  "python3.7",  "python3.6",
        "/usr/libexec/platform-python", "python",
    };
    return list;
}

std::string bootstrapScript(const std::vector<std::string>& interpreters,
                            const BecomeOptions& become) {
    // /usr/local/bin is where FreeBSD ports install Python; it may be missing
    // from PATH for non-interactive sessions.
    std::string s = "PATH=\"$PATH:/usr/local/bin:/usr/bin:/bin\"; for p in";
    for (const auto& i : interpreters)
        if (isSafeInterpreter(i)) s += " " + i;
    s += "; do if command -v \"$p\" >/dev/null 2>&1 && "
         "\"$p\" -c \"import sys;sys.exit(sys.version_info<(3,6))\" >/dev/null 2>&1; "
         "then ";
    if (!become.enabled) {
        s += "exec \"$p\" -I -c \"";
        s += kStage1;
        s += "\"; ";
    } else {
        // The interpreter is found as the login user (PATH differs under su/sudo)
        // and then started as the target user with its absolute path.
        s += "p=$(command -v \"$p\"); m=" + (become.method.empty() ? "auto" : become.method) +
             "; if [ $m = auto ]; then if [ \"$(uname -s)\" = FreeBSD ]; then m=su; else m=sudo; "
             "fi; fi; ";
        // su passes the command to the target user's shell (csh or sh on FreeBSD),
        // which must parse it: double quotes only, nothing else special inside.
        s += "if [ $m = su ]; then exec su " + become.user + " -c \"$p -I -c \\\"";
        s += kStage1Elevated;
        // sudo (and su -l) drop SSH_CONNECTION, which the agent needs to find
        // the sshd it came in through, so it also goes in as arguments.
        s += "\\\" $SSH_CONNECTION\"; fi; ";
        // -S: password from stdin (no terminal here). No -p: it can replace
        // every PAM prompt (always so with sudo-rs), turning e.g. a one-time
        // "Verification code:" into a password prompt. sudo's own prompt
        // ("[sudo] password for x: ") is recognised as it is.
        s += "exec sudo -S -u " + become.user + " \"$p\" -I -c \"";
        s += kStage1Elevated;
        s += "\" \"$SSH_CONNECTION\"; ";
    }
    s += "fi; done; echo ";
    s += kNoPythonMarker;
    s += "; exit 127";
    return s;
}

std::vector<std::string> buildConnectCommand(const std::string& host, const VarMap& vars,
                                             std::string* error, BecomeOptions become) {
    auto fail = [&](const std::string& msg) {
        if (error) *error = msg;
        return std::vector<std::string>{};
    };

    // Ansible variables may be Jinja templates; we can't evaluate those.
    for (const char* k : {"ansible_host", "ansible_ssh_host", "ansible_user", "ansible_ssh_user",
                          "ansible_port", "ansible_ssh_port", "ansible_connection",
                          "ansible_python_interpreter", "ansible_ssh_private_key_file",
                          "ansible_become_method", "ansible_become_user"}) {
        const auto it = vars.find(k);
        if (it != vars.end() && it->second.find("{{") != std::string::npos)
            return fail(std::string(k) + " uses a Jinja template, which is not supported");
    }

    std::vector<std::string> interpreters;
    const std::string configured = lookup(vars, {"ansible_python_interpreter"});
    if (!configured.empty() && configured.rfind("auto", 0) != 0) {
        if (!isSafeInterpreter(configured))
            return fail("unsupported ansible_python_interpreter '" + configured + "'");
        interpreters.push_back(configured);
    }
    for (const auto& i : defaultInterpreters()) interpreters.push_back(i);

    if (become.enabled) {
        if (auto m = lookup(vars, {"ansible_become_method"}); !m.empty()) become.method = m;
        if (auto u = lookup(vars, {"ansible_become_user"}); !u.empty()) become.user = u;
        if (!become.method.empty() && become.method != "sudo" && become.method != "su")
            return fail("unsupported become method '" + become.method + "' (sudo or su)");
        if (!isSafeWord(become.user))
            return fail("unsupported become user '" + become.user + "'");
    }
    const std::string script = bootstrapScript(interpreters, become);

    const std::string connection = lookup(vars, {"ansible_connection"});
    if (connection == "local") {
#ifdef _WIN32
        // The agent needs a Unix host (ptys, sudo/su); this machine isn't one.
        return fail("ansible_connection=local is not supported on Windows");
#else
        return {"/bin/sh", "-c", script};
#endif
    }
    if (!connection.empty() && connection != "ssh" && connection != "smart" &&
        connection != "paramiko")
        return fail("unsupported ansible_connection '" + connection + "'");

    std::string target = lookup(vars, {"ansible_host", "ansible_ssh_host"});
    if (target.empty()) target = host;
    if (target[0] == '-') return fail("refusing host name starting with '-'");

    std::string ssh = lookup(vars, {"ansible_ssh_executable"});
    std::vector<std::string> argv = {ssh.empty() ? "ssh" : expandUser(ssh), "-T"};
    // ssh keeps the first value it sees for an option, so inventory-supplied
    // arguments go before our defaults to be able to override them.
    for (const char* k : {"ansible_ssh_common_args", "ansible_ssh_extra_args"})
        for (auto& a : splitArgs(lookup(vars, {k}))) argv.push_back(std::move(a));
    argv.insert(argv.end(), {"-o", "BatchMode=yes",
                             "-o", "ConnectTimeout=120",
                             // lets ssh itself notice a dead network path (15 s x 8 = 120 s, like the ping timeout)
                             "-o", "ServerAliveInterval=15",
                             "-o", "ServerAliveCountMax=8"});
    if (auto user = lookup(vars, {"ansible_user", "ansible_ssh_user"}); !user.empty())
        argv.insert(argv.end(), {"-l", user});
    if (auto port = lookup(vars, {"ansible_port", "ansible_ssh_port"}); !port.empty())
        argv.insert(argv.end(), {"-p", port});
    if (auto key = lookup(vars, {"ansible_ssh_private_key_file", "ansible_private_key_file"});
        !key.empty())
        argv.insert(argv.end(), {"-i", expandUser(key)});
    argv.push_back(target);
    // The remote login shell may be csh/tcsh (FreeBSD), so hand everything to sh.
    argv.push_back("/bin/sh -c '" + script + "'");
    return argv;
}

Connection::Connection(std::vector<std::string> argv, ConnectionCallbacks callbacks)
    : argv_(std::move(argv)), callbacks_(std::move(callbacks)) {}

Connection::~Connection() {
    silent_ = true;
    disconnect();
    terminateProcess();
    if (reader_.joinable()) reader_.join();
}

void Connection::start() {
    if (argv_.empty()) {
        setState(ConnectionState::Failed, "no command to run");
        return;
    }
    ChildProcess::Options options;
    options.argv = argv_;
    options.env = extraEnv_;
    auto child = std::make_unique<ChildProcess>();
    std::string error;
    if (!child->start(options, &error)) {
        setState(ConnectionState::Failed, error);
        return;
    }
    child_ = std::move(child);
    setState(ConnectionState::Connecting);

    // ssh buffers this until the remote loader reads it. Through sudo/su it has
    // to wait: stdin carries the password first.
    if (!elevate_) sendAgent();

    reader_ = std::thread(&Connection::run, this);
}

void Connection::disconnect() {
    if (child_) child_->closeStdin();
    std::lock_guard lock(mutex_);
    if (!disconnectRequested_) {
        disconnectRequested_ = true;
        disconnectAt_ = Clock::now();
    }
}

void Connection::setElevation(std::string password) {
    std::lock_guard lock(mutex_);
    elevate_ = true;
    password_ = std::move(password);
}

void Connection::answerPrompt(std::string answer) {
    std::lock_guard lock(mutex_);
    if (promptPending_) promptAnswer_ = std::move(answer);
}

void Connection::cancelPrompt() {
    std::lock_guard lock(mutex_);
    if (promptPending_) promptCancelled_ = true;
}

void Connection::wipePassword() {
    std::lock_guard lock(mutex_);
    std::fill(password_.begin(), password_.end(), '\0');
    password_.clear();
}

void Connection::sendAgent() {
    writeAll(std::to_string(kAgentSource.size()) + "\n" + std::string(kAgentSource));
}

void Connection::terminateProcess() {
    std::lock_guard lock(mutex_);
    if (child_ && !exited_) child_->terminate();
}

bool Connection::notifyAgent(const json& msg) {
    if (state() != ConnectionState::Connected) return false;
    return writeAll(msg.dump() + "\n");
}

std::int64_t Connection::openPty(const std::string& command, int rows, int cols,
                                 PtyHandlers handlers) {
    std::int64_t sid;
    {
        std::lock_guard lock(mutex_);
        if (state_ != ConnectionState::Connected) return 0;
        sid = nextSession_++;
        sessions_[sid] = std::move(handlers);  // registered before any output can arrive
    }
    const json req = {{"op", "pty_open"}, {"session", sid},     {"command", command},
                      {"rows", rows},     {"cols", cols},       {"term", "xterm-256color"}};
    const bool sent = request(req, [this, sid](const json& reply) {
        if (reply.value("ok", false)) return;
        PtyHandlers h;
        {
            std::lock_guard lock(mutex_);
            const auto it = sessions_.find(sid);
            if (it == sessions_.end()) return;
            h = std::move(it->second);
            sessions_.erase(it);
        }
        if (h.onExit) h.onExit(json{{"error", reply.value("error", "could not start")}});
    });
    if (!sent) {
        std::lock_guard lock(mutex_);
        sessions_.erase(sid);
        return 0;
    }
    return sid;
}

void Connection::ptyInput(std::int64_t session, const std::string& bytes) {
    if (!bytes.empty())
        notifyAgent({{"op", "pty_input"}, {"session", session}, {"data", base64Encode(bytes)}});
}

void Connection::ptyResize(std::int64_t session, int rows, int cols) {
    notifyAgent({{"op", "pty_resize"}, {"session", session}, {"rows", rows}, {"cols", cols}});
}

void Connection::ptyClose(std::int64_t session) {
    notifyAgent({{"op", "pty_close"}, {"session", session}});
}

void Connection::failSessions(const std::string& error) {
    std::map<std::int64_t, PtyHandlers> sessions;
    {
        std::lock_guard lock(mutex_);
        sessions.swap(sessions_);
    }
    for (auto& [sid, h] : sessions)
        if (h.onExit) h.onExit(json{{"error", error}});
}

bool Connection::request(json req, Reply onReply) {
    std::int64_t id;
    {
        std::lock_guard lock(mutex_);
        if (state_ != ConnectionState::Connected) return false;
        id = nextId_++;
        pending_[id] = std::move(onReply);
    }
    req["id"] = id;
    if (!writeAll(req.dump() + "\n")) {
        std::lock_guard lock(mutex_);
        pending_.erase(id);
        return false;
    }
    return true;
}

ConnectionState Connection::state() const {
    std::lock_guard lock(mutex_);
    return state_;
}

std::string Connection::detail() const {
    std::lock_guard lock(mutex_);
    return detail_;
}

json Connection::info() const {
    std::lock_guard lock(mutex_);
    return info_;
}

std::optional<std::chrono::milliseconds> Connection::latency() const {
    std::lock_guard lock(mutex_);
    return latency_;
}

void Connection::setKeepalive(std::chrono::milliseconds interval,
                              std::chrono::milliseconds timeout) {
    std::lock_guard lock(mutex_);
    pingInterval_ = interval;
    pingTimeout_ = timeout;
}

void Connection::notify() {
    if (!silent_ && callbacks_.onStateChanged) callbacks_.onStateChanged();
}

bool Connection::keepalive() {
    const auto now = Clock::now();
    {
        std::lock_guard lock(mutex_);
        if (state_ != ConnectionState::Connected || disconnectRequested_) return false;
        if (pingOutstanding_) {
            if (now - pingSentAt_ <= pingTimeout_) return false;
            const auto secs = std::chrono::duration_cast<std::chrono::seconds>(pingTimeout_);
            failReason_ = "agent stopped responding (no reply to ping within " +
                          std::to_string(secs.count()) + " s)";
            return true;
        }
        if (now - pingSentAt_ < pingInterval_) return false;
        pingOutstanding_ = true;
        pingSentAt_ = now;
    }
    request({{"op", "ping"}}, [this, now](const json& reply) {
        if (!reply.value("ok", false)) return;  // connection is closing
        {
            std::lock_guard lock(mutex_);
            pingOutstanding_ = false;
            latency_ = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - now);
        }
        notify();
    });
    return false;
}

bool Connection::writeAll(const std::string& data) {
    // false once the remote side is gone; the reader thread reports that
    return child_ && child_->write(data);
}

void Connection::setState(ConnectionState state, std::string detail) {
    {
        std::lock_guard lock(mutex_);
        state_ = state;
        detail_ = std::move(detail);
    }
    notify();
}

void Connection::log(const std::string& line) {
    if (!silent_ && callbacks_.onLog) callbacks_.onLog(line);
}

void Connection::failPending(const std::string& error) {
    std::map<std::int64_t, Reply> pending;
    {
        std::lock_guard lock(mutex_);
        pending.swap(pending_);
    }
    for (auto& [id, cb] : pending)
        if (cb) cb(json{{"type", "reply"}, {"id", id}, {"ok", false}, {"error", error}});
}

void Connection::handleStdoutLine(const std::string& line) {
    if (line.empty()) return;
    const json msg = json::parse(line, nullptr, /*allow_exceptions=*/false);
    if (msg.is_discarded() || !msg.is_object()) {
        if (line == kNoPythonMarker) {
            std::lock_guard lock(mutex_);
            failReason_ = "no Python 3.6 or newer found on the host";
        } else {
            log("unexpected output: " + line);  // e.g. noise from a shell rc file
        }
        return;
    }

    const std::string type = msg.value("type", "");
    if (type == "hello") {
        {
            std::lock_guard lock(mutex_);
            info_ = msg.value("info", json::object());
        }
        setState(ConnectionState::Connected);
    } else if (type == "reply") {
        Reply cb;
        {
            std::lock_guard lock(mutex_);
            const auto it = pending_.find(msg.value("id", std::int64_t{-1}));
            if (it != pending_.end()) {
                cb = std::move(it->second);
                pending_.erase(it);
            }
        }
        if (cb) cb(msg);
    } else if (type == "pty_output") {
        std::function<void(std::string)> cb;
        {
            std::lock_guard lock(mutex_);
            const auto it = sessions_.find(msg.value("session", std::int64_t{-1}));
            if (it != sessions_.end()) cb = it->second.onOutput;
        }
        if (cb) cb(base64Decode(msg.value("data", "")));
    } else if (type == "pty_exit") {
        PtyHandlers h;
        {
            std::lock_guard lock(mutex_);
            const auto it = sessions_.find(msg.value("session", std::int64_t{-1}));
            if (it == sessions_.end()) return;
            h = std::move(it->second);
            sessions_.erase(it);
        }
        if (h.onExit) h.onExit(msg);
    } else if (type == "error") {
        log("agent: " + msg.value("error", line));
    } else {
        log("unknown message: " + line);
    }
}

void Connection::run() {
    std::string outBuf, errBuf;
    std::deque<std::string> recentErrors;
    bool termSent = false, sawHello = false;
    bool elevate, agentSent, passwordSent = false;
    {
        std::lock_guard lock(mutex_);
        elevate = elevate_;
    }
    agentSent = !elevate;
    auto started = Clock::now();
    auto lastOutput = started;  // a prompt is only taken as one once output pauses
    bool waitingForAnswer = false, promptAnswered = false;

    auto drainLines = [](std::string& buffer, const auto& onLine) {
        std::size_t pos;
        while ((pos = buffer.find('\n')) != std::string::npos) {
            std::string line = buffer.substr(0, pos);
            buffer.erase(0, pos + 1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            onLine(line);
        }
    };
    auto onOut = [&](const std::string& line) {
        if (!agentSent && line == kReadyMarker) {
            agentSent = true;
            wipePassword();
            log(passwordSent ? "authenticated, starting agent" : "starting agent");
            sendAgent();
            return;
        }
        handleStdoutLine(line);
        if (state() == ConnectionState::Connected) sawHello = true;
    };
    auto onErr = [&](const std::string& line) {
        if (line.empty()) return;
        if (!agentSent && passwordSent && line.find("Sorry") != std::string::npos) {
            std::lock_guard lock(mutex_);
            failReason_ = (promptAnswered ? "incorrect password or code (" : "incorrect password (") + line + ")";
        }
        recentErrors.push_back(line);
        if (recentErrors.size() > 5) recentErrors.pop_front();
        log(line);
    };

    while (child_->outputOpen()) {
        for (auto& o : child_->read(std::chrono::milliseconds(250))) {
            if (o.data.empty()) continue;  // that stream ended
            lastOutput = Clock::now();
            if (o.stream == ChildProcess::Stream::Out)
                outBuf += o.data, drainLines(outBuf, onOut);
            else
                errBuf += o.data, drainLines(errBuf, onErr);
        }

        // sudo prompts on stderr, su (OpenPAM without a terminal) on stdout; either
        // way the prompt has no newline yet.
        for (std::string* pending : {&outBuf, &errBuf}) {
            if (agentSent || termSent || waitingForAnswer) continue;
            if (!isPasswordPrompt(*pending)) {
                // Anything else asked (a one-time code, ...) goes to the user,
                // once the output has paused so a half-received line isn't taken for it.
                if (!isOtherPrompt(*pending) || Clock::now() - lastOutput < std::chrono::milliseconds(300)) continue;
                const std::string prompt = trimmedPrompt(*pending);
                log(*pending);
                pending->clear();
                if (!callbacks_.onPrompt || silent_) {
                    {
                        std::lock_guard lock(mutex_);
                        failReason_ = "the host asked \"" + prompt + "\", which magshell can't answer here";
                    }
                    terminateProcess();
                    termSent = true;
                    break;
                }
                {
                    std::lock_guard lock(mutex_);
                    promptPending_ = true;
                    promptAnswer_.reset();
                    promptCancelled_ = false;
                }
                waitingForAnswer = true;
                callbacks_.onPrompt(prompt);
                continue;
            }
            log(*pending);
            pending->clear();
            std::string password;
            {
                std::lock_guard lock(mutex_);
                if (passwordSent) failReason_ = promptAnswered ? "incorrect password or code" : "incorrect password";
                password = password_;
            }
            if (passwordSent) {  // asked again: the password was rejected
                terminateProcess();
                termSent = true;
                break;
            }
            passwordSent = true;
            writeAll(password + "\n");
            std::fill(password.begin(), password.end(), '\0');
        }

        if (waitingForAnswer && !termSent) {
            std::optional<std::string> answer;
            bool cancelled = false;
            {
                std::lock_guard lock(mutex_);
                answer.swap(promptAnswer_);
                cancelled = promptCancelled_;
                if (answer || cancelled) promptPending_ = false;
                if (cancelled) failReason_ = "cancelled at the host's prompt";
            }
            if (cancelled) {
                terminateProcess();
                termSent = true;
            } else if (answer) {
                writeAll(*answer + "\n");
                std::fill(answer->begin(), answer->end(), '\0');
                waitingForAnswer = false;
                promptAnswered = true;
                started = Clock::now();  // the start-up timeout was paused while we waited
            }
        }

        if (!termSent && keepalive()) {
            terminateProcess();
            termSent = true;
        }
        if (!termSent) {
            bool timedOut = false, graceOver = false;
            {
                std::lock_guard lock(mutex_);
                timedOut = state_ == ConnectionState::Connecting && !waitingForAnswer &&
                           Clock::now() - started > kHelloTimeout;
                graceOver = disconnectRequested_ && Clock::now() - disconnectAt_ > kDisconnectGrace;
                if (timedOut) failReason_ = "timed out waiting for the remote agent to start";
            }
            if (timedOut || graceOver) {
                terminateProcess();
                termSent = true;
            }
        }
    }
    if (!outBuf.empty()) onOut(outBuf);
    if (!errBuf.empty()) onErr(errBuf);
    wipePassword();

    const int status = child_->wait();
    child_->closeStdin();

    std::string reason;
    bool requested;
    {
        std::lock_guard lock(mutex_);
        exited_ = true;
        reason = failReason_;
        requested = disconnectRequested_;
    }
    failPending("connection closed");
    failSessions("connection closed");

    if (reason.empty() && requested) {
        setState(ConnectionState::Disconnected);
        return;
    }
    if (reason.empty()) {
        if (sawHello)
            reason = "connection lost (" + ChildProcess::describeExit(status) + ")";
        else if (!recentErrors.empty())
            reason = recentErrors.back();
        else
            reason = ChildProcess::describeExit(status);
    }
    setState(ConnectionState::Failed, reason);
}

}  // namespace magshell
