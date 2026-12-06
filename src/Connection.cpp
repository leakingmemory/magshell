// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Connection.h"

#include <cctype>
#include <cstdio>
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
constexpr auto kDisconnectGrace = std::chrono::seconds(3);

// Stage 1: reads "<length>\n<agent source>" from stdin and runs it.
// Must not contain quotes, '$', '`', '\' or '!' (it is embedded in the bootstrap script).
constexpr const char* kStage1 =
    "import sys;n=int(sys.stdin.buffer.readline());exec(sys.stdin.buffer.read(n))";
// The same, announcing itself first: through sudo the agent may only be sent
// once the password prompt (if any) has been answered.
constexpr const char* kStage1Elevated =
    "import sys;print(" MAGSHELL_READY ",flush=True);"
    "n=int(sys.stdin.buffer.readline());exec(sys.stdin.buffer.read(n))";
// su needs a terminal (FreeBSD's reads the password until end of input
// without one, and closes inherited descriptors), so it is run differently:
// the bootstrap prints this and the user, then starts an ordinary agent; that
// agent runs su in a pty, and the second agent's streams are tunnelled
// through the pty in base64 frames (see agent/tty_glue.py).
constexpr const char* kBecomeSuMarker = "MAGSHELL-BECOME-SU";
// What su runs in the pty, as the target user: raw mode (no line editing,
// echo or signals), the ready marker, then one base64 line holding the glue,
// which takes over. No quotes: it passes through the target user's shell.
constexpr const char* kTtyStage2 =
    "import sys,tty,termios,base64;tty.setraw(0);"
    // raw mode keeps IMAXBEL, with which FreeBSD rings the bell into our
    // output whenever the input queue fills up
    "a=termios.tcgetattr(0);a[0]&=~termios.IMAXBEL;termios.tcsetattr(0,termios.TCSANOW,a);"
    "print(" MAGSHELL_READY ",flush=True);"
    "exec(base64.b64decode(sys.stdin.buffer.raw.readline()))";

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

// Unterminated output for a message: control characters escaped, at most the last 160 characters.
std::string showPending(const std::string& pending) {
    std::string t = pending.size() > 160 ? "..." + pending.substr(pending.size() - 160) : pending;
    std::string out;
    for (const char c : t) {
        const auto u = static_cast<unsigned char>(c);
        if (u < 0x20 || u == 0x7f) {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\x%02x", u);
            out += buf;
        } else {
            out += c;
        }
    }
    return out;
}

}  // namespace

std::optional<std::pair<char, std::string>> parseTtyFrame(std::string line, std::string* dropped) {
    // The terminal may add control characters (FreeBSD's rings the bell when
    // its input queue fills): base64 has none, so drop them; then it is a
    // frame only if it's a tag followed by base64.
    auto isControl = [](char c) {
        const auto u = static_cast<unsigned char>(c);
        return u < 0x20 || u == 0x7f;
    };
    // Anywhere in the line: a bell, say, can land in the middle of a frame.
    std::string noise, kept;
    for (const char c : line) (isControl(c) ? noise : kept) += c;
    line = std::move(kept);
    if (line.empty() || (line[0] != 'O' && line[0] != 'E')) return std::nullopt;
    if (!std::all_of(line.begin() + 1, line.end(), [](char c) {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '+' || c == '/' || c == '=';
        }))
        return std::nullopt;
    if (dropped) *dropped = noise;
    return std::make_pair(line[0], base64Decode(line.substr(1)));
}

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
        // su: an ordinary agent first, which then runs su in a pty (see kBecomeSuMarker).
        s += "if [ $m = su ]; then echo ";
        s += std::string(kBecomeSuMarker) + " " + become.user;
        s += "; exec \"$p\" -I -c \"";
        s += kStage1;
        s += "\"; fi; ";
        // sudo drops SSH_CONNECTION, which the agent needs to find the sshd it
        // came in through, so it also goes in as arguments.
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
    // The transport is gone, so a write still in progress fails (EPIPE) and the writer sees this.
    {
        std::lock_guard lock(writeQueueMutex_);
        writerStop_ = true;
    }
    writeQueueCv_.notify_all();
    if (writer_.joinable()) writer_.join();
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
    writer_ = std::thread(&Connection::writerLoop, this);
    setState(ConnectionState::Connecting);

    // ssh buffers this until the remote loader reads it. Through sudo/su it has
    // to wait: stdin carries the password first.
    if (!elevate_) sendAgent();

    reader_ = std::thread(&Connection::run, this);
}

void Connection::disconnect() {
    // Closing stdin makes the agent exit; after what is already queued, so nothing is cut off.
    if (child_) {
        {
            std::lock_guard lock(writeQueueMutex_);
            writeClose_ = true;
        }
        writeQueueCv_.notify_all();
    }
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

bool Connection::writeRaw(const std::string& data) {
    // false once the remote side is gone (the reader thread reports that, and
    // fails the requests still waiting for replies)
    if (!child_ || writeFailed_) return false;
    {
        std::lock_guard lock(writeQueueMutex_);
        if (writeClose_ || writerStop_) return false;
        writeQueue_.push_back(data);
    }
    writeQueueCv_.notify_one();
    return true;
}

void Connection::writerLoop() {
    std::unique_lock lock(writeQueueMutex_);
    while (true) {
        writeQueueCv_.wait(lock, [this] { return !writeQueue_.empty() || writeClose_ || writerStop_; });
        if (!writeQueue_.empty()) {
            std::string data = std::move(writeQueue_.front());
            writeQueue_.pop_front();
            lock.unlock();
            if (!writeFailed_ && !child_->write(data)) writeFailed_ = true;
            // Passwords and answers pass through here too: leave no copy behind.
            std::fill(data.begin(), data.end(), '\0');
            lock.lock();
            continue;
        }
        if (writerStop_) return;
        if (writeClose_) {
            lock.unlock();
            child_->closeStdin();
            lock.lock();
            // Nothing more will be written; wait to be stopped.
            writeQueueCv_.wait(lock, [this] { return writerStop_; });
            return;
        }
    }
}

bool Connection::writeAll(const std::string& data) {
    if (!tunnelActive_) return writeRaw(data);
    // Through the su tunnel: base64 frames, typed into the pty by the first
    // agent. One writer at a time, so frames stay in order.
    std::lock_guard lock(tunnelWriteMutex_);
    std::string out;
    constexpr std::size_t kChunk = 24 * 1024;
    for (std::size_t off = 0; off < data.size(); off += kChunk) {
        const std::string frame = base64Encode(data.substr(off, kChunk)) + "\n";
        out += json{{"op", "pty_input"}, {"session", tunnelSession_}, {"data", base64Encode(frame)}}.dump() + "\n";
    }
    return writeRaw(out);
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

// A callback that throws on the reader thread would end the program
// (std::terminate): log it instead.
void Connection::safeCall(const std::function<void()>& fn) {
    try {
        fn();
    } catch (const std::exception& e) {
        log(std::string("internal error handling a reply: ") + e.what());
    } catch (...) {
        log("internal error handling a reply");
    }
}

void Connection::failPending(const std::string& error) {
    std::map<std::int64_t, Reply> pending;
    {
        std::lock_guard lock(mutex_);
        pending.swap(pending_);
    }
    for (auto& [id, cb] : pending)
        if (cb) safeCall([&] { cb(json{{"type", "reply"}, {"id", id}, {"ok", false}, {"error", error}}); });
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
        if (cb) safeCall([&] { cb(msg); });
    } else if (type == "pty_output") {
        std::function<void(std::string)> cb;
        {
            std::lock_guard lock(mutex_);
            const auto it = sessions_.find(msg.value("session", std::int64_t{-1}));
            if (it != sessions_.end()) cb = it->second.onOutput;
        }
        if (cb) safeCall([&] { cb(base64Decode(msg.value("data", ""))); });
    } else if (type == "pty_exit") {
        PtyHandlers h;
        {
            std::lock_guard lock(mutex_);
            const auto it = sessions_.find(msg.value("session", std::int64_t{-1}));
            if (it == sessions_.end()) return;
            h = std::move(it->second);
            sessions_.erase(it);
        }
        if (h.onExit) safeCall([&] { h.onExit(msg); });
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
    auto passwordSentAt = started;
    // su through a pty of a first, unprivileged agent (see kBecomeSuMarker).
    bool tunnel = false, tunnelOpened = false, tunnelUp = false, answerToTunnel = false;
    std::string tunnelUser, tunnelPre, tunnelFrames, tunnelOut, tunnelErr, tunnelLast;
    std::vector<std::string> secrets;  // sent into the pty: never logged, should su echo them
    std::size_t tunnelFrameCount = 0;
    bool tunnelNoiseLogged = false;
    auto tunnelUpAt = started;
    std::int64_t tunnelSid = 0;
    // Types text into the su pty, through the first agent.
    auto ptyInputRaw = [&](const std::string& text) {
        writeRaw(json{{"op", "pty_input"}, {"session", tunnelSid}, {"data", base64Encode(text)}}.dump() + "\n");
    };
    auto fail = [&](const std::string& reason) {
        {
            std::lock_guard lock(mutex_);
            if (failReason_.empty()) failReason_ = reason;
        }
        terminateProcess();
        termSent = true;
    };
    // Output of the su pty: plain text until the ready marker, then frames.
    auto onTunnelOutput = [&](std::string bytes) {
        if (!tunnelUp) {
            for (const char c : bytes)
                if (c != '\r') tunnelPre += c;
            std::size_t pos;
            while (!tunnelUp && (pos = tunnelPre.find('\n')) != std::string::npos) {
                const std::string line = tunnelPre.substr(0, pos);
                tunnelPre.erase(0, pos + 1);
                if (line == kReadyMarker) {
                    // The target user's Python is up, its terminal raw: send the glue, then the agent.
                    tunnelUp = true;
                    tunnelUpAt = Clock::now();
                    for (auto& sec : secrets) std::fill(sec.begin(), sec.end(), '\0');
                    secrets.clear();
                    wipePassword();
                    log(passwordSent ? "authenticated, starting agent" : "starting agent");
                    ptyInputRaw(base64Encode(std::string(kTtyGlueSource)) + "\n");
                    tunnelFrames = std::move(tunnelPre);  // anything after the marker is framed
                    tunnelPre.clear();
                    tunnelActive_ = true;
                    sendAgent();
                    bytes.clear();
                    break;
                }
                if (std::find(secrets.begin(), secrets.end(), line) != secrets.end()) continue;  // echoed
                if (line.empty()) continue;
                if (passwordSent && line.find("Sorry") != std::string::npos) {
                    std::lock_guard lock(mutex_);
                    failReason_ = (promptAnswered ? "incorrect password or code (" : "incorrect password (") + line + ")";
                }
                tunnelLast = line;
                log(line);
            }
            if (!tunnelUp) return;
        }
        tunnelFrames += bytes;
        std::size_t pos;
        while ((pos = tunnelFrames.find('\n')) != std::string::npos) {
            std::string frame = tunnelFrames.substr(0, pos);
            tunnelFrames.erase(0, pos + 1);
            std::string dropped;
            const auto parsed = parseTtyFrame(frame, &dropped);
            if (!parsed) {
                // Something else wrote to the terminal (an error message, say).
                if (!frame.empty()) log("terminal: " + frame);
                continue;
            }
            if (!dropped.empty() && !tunnelNoiseLogged) {
                tunnelNoiseLogged = true;
                log("ignoring control characters the terminal adds: \"" + showPending(dropped) + "\"");
            }
            ++tunnelFrameCount;
            std::string& stream = parsed->first == 'E' ? tunnelErr : tunnelOut;
            stream += parsed->second;
            std::size_t nl;
            while ((nl = stream.find('\n')) != std::string::npos) {
                const std::string line = stream.substr(0, nl);
                stream.erase(0, nl + 1);
                if (&stream == &tunnelErr) {
                    if (!line.empty()) log(line);
                } else {
                    handleStdoutLine(line);
                }
            }
        }
    };
    auto onTunnelExit = [&](const json& exit) {
        if (tunnelUp) {
            fail("the superuser agent ended");
        } else if (passwordSent && tunnelLast.find("Sorry") != std::string::npos) {
            fail((promptAnswered ? "incorrect password or code (" : "incorrect password (") + tunnelLast + ")");
        } else {
            const std::string how = exit.contains("rc") ? "exit status " + std::to_string(exit.value("rc", 0))
                                    : exit.contains("signal") ? "signal " + std::to_string(exit.value("signal", 0))
                                                              : exit.value("error", std::string("ended"));
            fail("su did not start the agent (" + (tunnelLast.empty() ? how : tunnelLast) + ")");
        }
    };
    // Asks the first agent to run su in a pty, the way it runs a shell.
    auto openTunnel = [&](const std::string& python) {
        // The path goes into nested shell quoting: only plain characters.
        const bool plain = !python.empty() && std::all_of(python.begin(), python.end(), [](char c) {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '/' || c == '.' || c == '_' || c == '-' ||
                   c == '+';
        });
        if (!plain) {
            fail("cannot run su: unusual Python path \"" + python + "\"");
            return;
        }
        PtyHandlers handlers;
        handlers.onOutput = [&](std::string bytes) { onTunnelOutput(std::move(bytes)); };
        handlers.onExit = [&](const json& exit) { onTunnelExit(exit); };
        {
            std::lock_guard lock(mutex_);
            tunnelSid = nextSession_++;
            tunnelSession_ = tunnelSid;
            sessions_[tunnelSid] = std::move(handlers);
        }
        // Through /bin/sh whatever the login shell is; su hands the command to
        // the target user's shell (sh or csh), so double quotes only there.
        const std::string command = "exec /bin/sh -c 'exec su " + tunnelUser + " -c \"" + python + " -I -c \\\"" +
                                    kTtyStage2 + "\\\" $SSH_CONNECTION\"'";
        writeRaw(json{{"op", "pty_open"}, {"session", tunnelSid}, {"command", command}, {"rows", 24},
                      {"cols", 200}, {"term", "dumb"}}.dump() + "\n");
    };
    bool slowLogged = false;
    // Where start-up got to, and what the host printed last without a newline.
    auto startupStage = [&]() -> std::string {
        std::string stage;
        if (tunnel && tunnelUp && !sawHello)
            stage = "the agent was sent through su's terminal, but it never reported in (" +
                    std::to_string(tunnelFrameCount) + " frames back)";
        else if (tunnel && !tunnelUp)
            stage = !tunnelOpened ? "the first agent never reported in"
                    : passwordSent ? "the password was sent to su, but it never started Python"
                                   : "no password prompt from su";
        else if (elevate && !agentSent)
            stage = passwordSent ? "the password was sent, but sudo/su never started Python"
                                 : "no password prompt from sudo/su";
        else if (agentSent && !sawHello)
            stage = "the agent was sent, but it never reported in";
        std::string pending;
        if (!outBuf.empty()) pending += " stdout \"" + showPending(outBuf) + "\"";
        if (!errBuf.empty()) pending += " stderr \"" + showPending(errBuf) + "\"";
        if (!tunnelPre.empty()) pending += " terminal \"" + showPending(tunnelPre) + "\"";
        if (!tunnelFrames.empty()) pending += " terminal \"" + showPending(tunnelFrames) + "\"";
        if (!pending.empty()) stage += (stage.empty() ? "" : "; ") + std::string("unfinished output:") + pending;
        return stage;
    };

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
        if (!agentSent && elevate && line.rfind(std::string(kBecomeSuMarker) + " ", 0) == 0) {
            // su: start an ordinary agent first; it will run su for us.
            tunnel = true;
            tunnelUser = line.substr(std::strlen(kBecomeSuMarker) + 1);
            agentSent = true;
            log("using su in a terminal to become " + tunnelUser);
            sendAgent();
            return;
        }
        if (tunnel && !tunnelOpened) {
            const json msg = json::parse(line, nullptr, false);
            if (msg.is_object() && msg.value("type", "") == "hello") {
                tunnelOpened = true;
                openTunnel(msg.value("info", json::object()).value("executable", ""));
                return;
            }
        }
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
        for (std::string* pending : {&outBuf, &errBuf, &tunnelPre}) {
            const bool viaTunnel = pending == &tunnelPre;
            if (termSent || waitingForAnswer) continue;
            if (viaTunnel ? !tunnelOpened || tunnelUp : agentSent) continue;
            // When the answer was already waiting (the password sent ahead to
            // su), the next output follows the password prompt directly, e.g.
            // "Password:Verification code: ": take the password prompt on its own.
            std::string head = *pending;
            if (const auto colon = pending->find(':'); colon != std::string::npos) {
                std::size_t end = colon + 1;
                while (end < pending->size() && ((*pending)[end] == ' ' || (*pending)[end] == '\t')) ++end;
                if (end < pending->size() && isPasswordPrompt(pending->substr(0, end))) head = pending->substr(0, end);
            }
            if (!isPasswordPrompt(head)) {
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
                answerToTunnel = viaTunnel;
                callbacks_.onPrompt(prompt);
                continue;
            }
            log(head);
            pending->erase(0, head.size());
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
            passwordSentAt = Clock::now();
            if (viaTunnel) {
                secrets.push_back(password);
                ptyInputRaw(password + "\n");
            } else {
                writeAll(password + "\n");
            }
            std::fill(password.begin(), password.end(), '\0');
        }

        if (!sawHello && tunnelUp && state() == ConnectionState::Connected) sawHello = true;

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
                if (answerToTunnel) {
                    secrets.push_back(*answer);
                    ptyInputRaw(*answer + "\n");
                } else {
                    writeAll(*answer + "\n");
                }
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
                           Clock::now() - started > startupTimeout_;
                graceOver = disconnectRequested_ && Clock::now() - disconnectAt_ > kDisconnectGrace;
            }
            if (timedOut) {
                const std::string stage = startupStage();
                std::lock_guard lock(mutex_);
                failReason_ = "timed out waiting for the remote agent to start" +
                              (stage.empty() ? std::string() : " (" + stage + ")");
            }
            // A progress note while becoming another user takes unusually long.
            if (!timedOut && elevate && passwordSent && (tunnel ? !tunnelUp : !agentSent) && !waitingForAnswer &&
                !slowLogged &&
                Clock::now() - passwordSentAt > std::chrono::seconds(20)) {
                slowLogged = true;
                log("still waiting after the password: " + startupStage());
            }
            if (!timedOut && tunnelUp && !sawHello && !slowLogged &&
                Clock::now() - tunnelUpAt > std::chrono::seconds(20)) {
                slowLogged = true;
                log("still waiting: " + startupStage());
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
