# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# magshell remote agent.
#
# This file is never copied to the remote host. magshell sends it over the
# ssh connection's stdin and a tiny loader exec()s it from memory. It talks
# newline-delimited JSON on stdin/stdout and exits as soon as stdin closes,
# so nothing is left behind once the connection goes away.
#
# Must stay compatible with Python 3.6 and use only the standard library.
import sys

sys.dont_write_bytecode = True

import base64
import errno
import fcntl
import hashlib
import json
import os
import platform
import pty
import queue
import signal
import socket
import stat as stat_mod
import struct
import subprocess
import termios
import threading
import warnings

# Python 3.12+ warns about fork() in a threaded process; pty sessions fork and
# exec immediately, which is safe.
warnings.filterwarnings("ignore", category=DeprecationWarning)

PROTOCOL_VERSION = 2

_in = sys.stdin.buffer
_out = sys.stdout.buffer
# Stray print()s must not corrupt the message channel.
sys.stdout = sys.stderr

_write_lock = threading.Lock()
_children = set()
_children_lock = threading.Lock()


def send(msg):
    data = json.dumps(msg, separators=(",", ":")).encode("utf-8") + b"\n"
    with _write_lock:
        _out.write(data)
        _out.flush()


def _os_pretty_name(system, release):
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip("\"'")
    except OSError:
        pass
    return "%s %s" % (system, release)


def system_info():
    u = platform.uname()
    try:
        import pwd
        user = pwd.getpwuid(os.geteuid()).pw_name
    except Exception:
        user = str(os.geteuid())
    return {
        "hostname": socket.gethostname(),
        "system": u.system,
        "release": u.release,
        "machine": u.machine,
        "os": _os_pretty_name(u.system, u.release),
        "user": user,
        "python": platform.python_version(),
        "executable": sys.executable,
        "pid": os.getpid(),
    }


def _kill_group(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        pass


def op_ping(req):
    return {"pong": True}


def op_info(req):
    return system_info()


def op_exec(req):
    if "argv" in req:
        args, shell = [str(a) for a in req["argv"]], False
    elif "shell" in req:
        args, shell = str(req["shell"]), True
    else:
        raise ValueError("exec needs 'argv' or 'shell'")

    proc = subprocess.Popen(
        args,
        shell=shell,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=req.get("cwd") or os.path.expanduser("~"),
        start_new_session=True,  # own process group, so timeouts can kill the whole tree
    )
    with _children_lock:
        _children.add(proc)
    timed_out = False
    try:
        try:
            out, err = proc.communicate(timeout=req.get("timeout"))
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_group(proc)
            out, err = proc.communicate()
    finally:
        with _children_lock:
            _children.discard(proc)
    return {
        "rc": proc.returncode,
        "stdout": out.decode("utf-8", "replace"),
        "stderr": err.decode("utf-8", "replace"),
        "timed_out": timed_out,
    }


def _user_shell():
    try:
        import pwd
        shell = pwd.getpwuid(os.getuid()).pw_shell
        if shell and os.access(shell, os.X_OK):
            return shell
    except Exception:
        pass
    return "/bin/sh"


def _login_env(shell):
    """The environment for a new session, with the identity of the user we run
    as (like sshd/login set it): under su the agent inherits the invoking
    user's HOME/USER/LOGNAME, which would put a root shell in their home."""
    env = dict(os.environ)
    try:
        import pwd
        pw = pwd.getpwuid(os.getuid())
        env["HOME"] = pw.pw_dir
        env["USER"] = env["LOGNAME"] = pw.pw_name
    except Exception:
        pass
    env["SHELL"] = shell
    return env


def _reset_signals():
    """Give the new session pristine signal state, like sshd does.

    Ignored signals stay ignored across exec, and the agent may have inherited
    some (Python ignores SIGPIPE; a background launch ignores SIGINT/SIGQUIT),
    which would e.g. make Ctrl+C do nothing in the terminal.
    """
    if hasattr(signal, "valid_signals"):
        sigs = signal.valid_signals()
    else:
        sigs = range(1, signal.NSIG)
    for sig in sigs:
        if sig in (signal.SIGKILL, signal.SIGSTOP):
            continue
        try:
            signal.signal(sig, signal.SIG_DFL)
        except (OSError, ValueError, RuntimeError):
            pass
    if hasattr(signal, "pthread_sigmask"):
        signal.pthread_sigmask(signal.SIG_SETMASK, [])


class PtySession(object):
    """A command (or login shell) running on its own pseudo-terminal."""

    def __init__(self, sid, command, rows, cols, term):
        self.sid = sid
        shell = _user_shell()
        if command:
            argv = [shell, "-c", command]  # what `ssh host command` does
        else:
            argv = ["-" + os.path.basename(shell)]  # login shell, like plain `ssh host`
        env = _login_env(shell)
        env["TERM"] = term or "xterm-256color"

        pid, fd = pty.fork()
        if pid == 0:  # child: exec as fast as possible
            try:
                fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
                _reset_signals()
                try:
                    os.chdir(env.get("HOME") or "/")
                except OSError:
                    pass
                os.execve(shell, argv, env)
            except BaseException as e:
                try:
                    os.write(2, ("magshell: cannot run %s: %s\r\n" % (shell, e)).encode())
                except BaseException:
                    pass
            os._exit(127)

        self.pid = pid
        self.fd = fd
        self.inbox = queue.Queue()
        for target in (self._reader, self._writer):
            t = threading.Thread(target=target)
            t.daemon = True
            t.start()

    def _reader(self):
        while True:
            try:
                data = os.read(self.fd, 65536)
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                break  # EIO on Linux once the terminal is gone
            if not data:
                break  # EOF on FreeBSD
            send({"type": "pty_output", "session": self.sid,
                  "data": base64.b64encode(data).decode("ascii")})
        _, status = os.waitpid(self.pid, 0)
        self.inbox.put(None)
        # Forget the session before closing its terminal, so a resize or
        # keystroke arriving now finds no session rather than a closed fd.
        with _sessions_lock:
            _sessions.pop(self.sid, None)
        try:
            os.close(self.fd)
        except OSError:
            pass
        msg = {"type": "pty_exit", "session": self.sid}
        if os.WIFSIGNALED(status):
            msg["signal"] = os.WTERMSIG(status)
        else:
            msg["rc"] = os.WEXITSTATUS(status)
        send(msg)

    def _writer(self):
        while True:
            data = self.inbox.get()
            if data is None:
                return
            while data:
                try:
                    n = os.write(self.fd, data)
                except OSError as e:
                    if e.errno == errno.EINTR:
                        continue
                    return
                data = data[n:]

    def resize(self, rows, cols):
        try:
            fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
        except OSError as e:
            # The program just ended and took the terminal with it.
            if e.errno not in (errno.EBADF, errno.EIO, errno.ENOTTY, errno.ENXIO):
                raise

    def signal(self, signum):
        os.killpg(self.pid, signum)  # the child is a session (and group) leader

    def _groups(self):
        """The session leader's group plus the terminal's foreground job."""
        groups = [self.pid]
        try:
            fg = os.tcgetpgrp(self.fd)
            if fg > 0 and fg != self.pid:
                groups.append(fg)
        except OSError:
            pass
        return groups

    def hangup(self):
        """Like closing a terminal window: SIGHUP, then SIGKILL if ignored."""
        groups = self._groups()
        for pgid in groups:
            try:
                os.killpg(pgid, signal.SIGHUP)
            except OSError:
                pass

        def force():
            with _sessions_lock:
                alive = _sessions.get(self.sid) is self
            if alive:
                for pgid in groups:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except OSError:
                        pass

        t = threading.Timer(5.0, force)
        t.daemon = True
        t.start()


_sessions = {}
_sessions_lock = threading.Lock()


def _session(req):
    with _sessions_lock:
        s = _sessions.get(req.get("session"))
    if s is None and req.get("id") is not None:
        raise KeyError("no such session %r" % (req.get("session"),))
    # Without an id it is a notification (keystrokes, resizes) that may cross
    # with the session ending: nothing to do and nobody to tell.
    return s


def op_pty_open(req):
    sid = req["session"]
    with _sessions_lock:
        if sid in _sessions:
            raise ValueError("session %r already exists" % (sid,))
    s = PtySession(sid, req.get("command") or "", int(req.get("rows") or 24),
                   int(req.get("cols") or 80), req.get("term"))
    with _sessions_lock:
        _sessions[sid] = s
    return {"session": sid, "pid": s.pid}


def op_pty_input(req):
    s = _session(req)
    if s is not None:
        s.inbox.put(base64.b64decode(req["data"]))


def op_pty_resize(req):
    s = _session(req)
    if s is not None:
        s.resize(int(req["rows"]), int(req["cols"]))


def op_pty_signal(req):
    s = _session(req)
    if s is not None:
        s.signal(getattr(signal, "SIG" + str(req["signal"]).upper().replace("SIG", "")))


def op_pty_close(req):
    s = _session(req)
    if s is not None:
        s.hangup()


MAX_KEYS_FILE = 4 * 1024 * 1024
_keys_lock = threading.Lock()  # one edit at a time


def _keys_owner(req):
    import pwd
    name = req.get("user")
    return pwd.getpwnam(name) if name else pwd.getpwuid(os.getuid())


def _keys_path(req):
    """(user name, path) of the authorized_keys file a request is about: that of
    `user` (default: the user we run as), or the file at `path` (for an
    AuthorizedKeysFile outside ~/.ssh)."""
    pw = _keys_owner(req)
    return pw.pw_name, req.get("path") or os.path.join(pw.pw_dir, ".ssh", "authorized_keys")


def _read_keys_file(path):
    with open(path, "rb") as f:
        data = f.read(MAX_KEYS_FILE + 1)
    if len(data) > MAX_KEYS_FILE:
        raise ValueError("%s is larger than %d bytes" % (path, MAX_KEYS_FILE))
    return data


def op_authorized_keys(req):
    user, path = _keys_path(req)
    try:
        data = _read_keys_file(path)
    except (IOError, OSError) as e:
        if e.errno != errno.ENOENT:
            raise
        return {"user": user, "path": path, "exists": False, "content": "",
                "sha256": hashlib.sha256(b"").hexdigest(), "utf8": True}
    try:
        text, utf8 = data.decode("utf-8"), True
    except UnicodeDecodeError:
        text, utf8 = data.decode("utf-8", "replace"), False
    # sha256 lets an edit check that the file is still what the client saw.
    return {"user": user, "path": path, "exists": True, "content": text,
            "sha256": hashlib.sha256(data).hexdigest(), "utf8": utf8}


def _sshd_config():
    """sshd's effective settings from `sshd -T` (needs root): {lower-case
    keyword: [values]}, and where they came from; ({}, reason) if that fails.
    Match blocks aren't taken into account."""
    for sshd in ("/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"):
        if not os.access(sshd, os.X_OK):
            continue
        try:
            proc = subprocess.Popen([sshd, "-T"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            out, _ = proc.communicate(timeout=15)
        except Exception:
            return {}, "could not run " + sshd + " -T"
        if proc.returncode != 0:
            return {}, sshd + " -T failed"
        config = {}
        for line in out.decode("utf-8", "replace").splitlines():
            key, _, value = line.partition(" ")
            if key:
                config.setdefault(key.lower(), []).append(value.strip())
        return config, sshd + " -T"
    return {}, "no sshd found"


def _sshd_keys_settings():
    """(AuthorizedKeysFile patterns, where they came from, AuthorizedKeysCommand)
    as sshd uses them, else OpenSSH's defaults."""
    config, source = _sshd_config()
    files = " ".join(config.get("authorizedkeysfile", [])).split()
    command = " ".join(v for v in config.get("authorizedkeyscommand", []) if v != "none")
    if files and files != ["none"]:
        return files, source, command
    return [".ssh/authorized_keys", ".ssh/authorized_keys2"], "OpenSSH defaults", command


def _expand_keys_pattern(pattern, pw):
    """An AuthorizedKeysFile pattern for one account: %h home, %u user, %U uid, %% %."""
    out, i = [], 0
    while i < len(pattern):
        c = pattern[i]
        if c == "%" and i + 1 < len(pattern):
            t = pattern[i + 1]
            out.append({"h": pw.pw_dir, "u": pw.pw_name, "U": str(pw.pw_uid), "%": "%"}.get(t, "%" + t))
            i += 2
        else:
            out.append(c)
            i += 1
    path = "".join(out)
    return path if path.startswith("/") else os.path.join(pw.pw_dir, path)


def op_authorized_keys_all(req):
    """Every account's authorized_keys files (needs root): for each account in
    the password database, each AuthorizedKeysFile that exists, read like
    op_authorized_keys. The account we run as is always listed, with its
    first file even if missing, so keys can be added to it."""
    import pwd
    if os.geteuid() != 0:
        raise ValueError("listing every account's keys needs a superuser connection")
    patterns, source, command = _sshd_keys_settings()
    me = pwd.getpwuid(os.geteuid()).pw_name
    accounts, seen, total = [], set(), 0
    users = sorted(pwd.getpwall(), key=lambda p: (p.pw_uid != 0, p.pw_name))
    for pw in users:
        if pw.pw_name in seen:
            continue
        seen.add(pw.pw_name)
        for i, pattern in enumerate(patterns):
            path = _expand_keys_pattern(pattern, pw)
            exists = os.path.lexists(path)
            if not exists and not (pw.pw_name == me and i == 0):
                continue
            entry = {"user": pw.pw_name, "uid": pw.pw_uid, "home": pw.pw_dir, "shell": pw.pw_shell,
                     "path": path}
            try:
                entry.update(op_authorized_keys({"user": pw.pw_name, "path": path}))
                total += len(entry.get("content", ""))
                if total > 8 * MAX_KEYS_FILE:
                    raise ValueError("too much authorized_keys data on this host")
            except (IOError, OSError, ValueError) as e:
                entry["error"] = "%s: %s" % (type(e).__name__, e)
            accounts.append(entry)
    return {"accounts": accounts, "source": source, "patterns": patterns,
            "keys_command": command, "users_checked": len(seen)}


def _replace_file(path, data, new_owner=None):
    """Atomically replaces `path` (following symlinks) with `data`, keeping
    its permissions and owner: sshd's StrictModes rejects a file that has
    become group/world-writable or changed hands. A file that doesn't exist
    yet is created 0600, owned by `new_owner` (uid, gid) if we are root."""
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
        mode, owner = stat_mod.S_IMODE(st.st_mode), (st.st_uid, st.st_gid)
    except OSError as e:
        if e.errno != errno.ENOENT:
            raise
        mode, owner = 0o600, new_owner
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(real), prefix=".authorized_keys.magshell-")
    try:
        os.fchmod(fd, mode)
        if os.geteuid() == 0 and owner and owner != (0, 0):
            os.fchown(fd, owner[0], owner[1])
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.rename(tmp, real)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(os.path.dirname(real), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass


def op_authorized_keys_comment(req):
    """Comments out lines of an authorized_keys file, prefixing them with
    `prefix`. Each entry of `lines` is {"line": n (1-based), "contains": text}
    and the line must still contain that text (the key material). Refuses if
    the file no longer hashes to `expect_sha256`, i.e. it changed after the
    client read it."""
    user, path = _keys_path(req)
    with _keys_lock:
        data = _read_keys_file(path)
        if hashlib.sha256(data).hexdigest() != req["expect_sha256"]:
            raise ValueError("%s has changed since it was read; refresh and try again" % path)
        lines = data.split(b"\n")  # endings (\n, \r\n) are kept by splitting/joining on \n
        prefix = req["prefix"].encode("utf-8")
        if b"\n" in prefix or not prefix.lstrip().startswith(b"#"):
            raise ValueError("prefix must be a single comment")
        changed = 0
        for entry in req["lines"]:
            n = int(entry["line"])
            if not 1 <= n <= len(lines):
                raise ValueError("line %d is out of range" % n)
            line = lines[n - 1]
            if entry["contains"].encode("utf-8") not in line:
                raise ValueError("line %d no longer holds that key" % n)
            if line.lstrip().startswith(b"#"):
                continue  # already commented out
            lines[n - 1] = prefix + line
            changed += 1
        new = b"\n".join(lines)
        if changed:
            _replace_file(path, new)
    return {"user": user, "path": path, "changed": changed,
            "sha256": hashlib.sha256(new).hexdigest()}


def op_authorized_keys_append(req):
    """Appends key lines to an authorized_keys file. Each entry of `keys` is
    {"text": full line, "material": base64 key material}; a key whose
    material already appears on an active (uncommented) line is skipped.
    Refuses if the file no longer hashes to `expect_sha256` (a missing file
    hashes as empty). Creates ~/.ssh (0700) and the file (0600) if needed."""
    pw = _keys_owner(req)
    user, path = _keys_path(req)
    with _keys_lock:
        try:
            data = _read_keys_file(path)
        except (IOError, OSError) as e:
            if e.errno != errno.ENOENT:
                raise
            data = None
        if hashlib.sha256(data or b"").hexdigest() != req["expect_sha256"]:
            raise ValueError("%s has changed since it was read; refresh and try again" % path)

        present = set()
        for line in (data or b"").split(b"\n"):
            if not line.lstrip().startswith(b"#"):
                present.update(line.split())
        added, skipped, new = 0, 0, data or b""
        for entry in req["keys"]:
            text = entry["text"].encode("utf-8")
            if b"\n" in text or b"\r" in text:
                raise ValueError("a key must be a single line")
            material = entry["material"].encode("utf-8")
            if material in present:
                skipped += 1
                continue
            if new and not new.endswith(b"\n"):
                new += b"\n"
            new += text + b"\n"
            present.add(material)
            added += 1

        if added:
            ssh_dir = os.path.dirname(os.path.realpath(path))
            if data is None and not os.path.isdir(ssh_dir):
                os.mkdir(ssh_dir, 0o700)  # e.g. a fresh account without ~/.ssh
                if os.geteuid() == 0 and pw.pw_uid != 0:
                    os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
            _replace_file(path, new, (pw.pw_uid, pw.pw_gid))
    return {"user": user, "path": path, "added": added, "skipped": skipped,
            "created": data is None and added > 0,
            "sha256": hashlib.sha256(new).hexdigest()}


# Launch arguments after -c: the bootstrap passes $SSH_CONNECTION here, since
# sudo drops it from the environment.
_launch_args = list(sys.argv[1:])

KEXINIT_FIELDS = ("kex", "host_key", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c",
                  "compression_c2s", "compression_s2c", "languages_c2s", "languages_s2c")


def _ssh_endpoint(req):
    if req.get("address"):
        return str(req["address"]), int(req.get("port", 22))
    conn = os.environ.get("SSH_CONNECTION") or " ".join(_launch_args)
    parts = conn.split()
    if len(parts) != 4:
        raise ValueError("not connected over ssh (no SSH_CONNECTION)")
    return parts[2], int(parts[3])


def _recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ValueError("server closed the connection during key exchange")
        data += chunk
    return data


def parse_kexinit(payload):
    """Algorithm lists from an SSH_MSG_KEXINIT payload (RFC 4253 7.1)."""
    if len(payload) < 17 or payload[0] != 20:
        raise ValueError("expected KEXINIT, got message type %d" % (payload[0] if payload else -1))
    pos = 17  # message type + 16-byte cookie
    out = {}
    for field in KEXINIT_FIELDS:
        if pos + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        pos += 4
        if pos + n > len(payload):
            raise ValueError("truncated KEXINIT")
        text = payload[pos:pos + n].decode("ascii", "replace")
        pos += n
        out[field] = [a for a in text.split(",") if a]
    return out


def op_ssh_kexinit(req):
    """Connects to the sshd this session came in through (or address/port) and
    returns its identification string and the algorithms its KEXINIT offers.
    Only the unencrypted start of the handshake is read; nothing is negotiated."""
    address, port = _ssh_endpoint(req)
    timeout = float(req.get("timeout", 15))
    sock = socket.create_connection((address, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        sock.sendall(b"SSH-2.0-magshell_audit\r\n")
        # The server may send other lines before its identification string.
        banner = None
        buf = b""
        for _ in range(64):
            while b"\n" not in buf:
                chunk = sock.recv(256)
                if not chunk:
                    raise ValueError("server closed the connection before identifying itself")
                buf += chunk
                if len(buf) > 8192:
                    raise ValueError("no SSH identification string")
            line, buf = buf.split(b"\n", 1)
            if line.startswith(b"SSH-"):
                banner = line.rstrip(b"\r").decode("utf-8", "replace")
                break
        if banner is None:
            raise ValueError("no SSH identification string")
        if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
            raise ValueError("not an SSH 2 server: %s" % banner)
        # The first binary packet: uint32 length, byte padding length, payload, padding.
        while len(buf) < 5:
            chunk = sock.recv(4096)
            if not chunk:
                raise ValueError("server closed the connection during key exchange")
            buf += chunk
        length, padding = struct.unpack(">IB", buf[:5])
        if length < 1 + padding or length > 35000:
            raise ValueError("bad packet length %d" % length)
        rest = 4 + length - len(buf)
        if rest > 0:
            buf += _recv_exact(sock, rest)
        payload = buf[5:4 + length - padding]
        result = parse_kexinit(payload)
    finally:
        sock.close()
    result.update({"banner": banner, "address": address, "port": port})
    return result



# ---------------------------------------------------------------- login accounts

_HASH_SCHEMES = {"1": "md5", "2": "bcrypt", "2a": "bcrypt", "2b": "bcrypt", "2x": "bcrypt", "2y": "bcrypt",
                 "3": "nthash", "5": "sha256", "6": "sha512", "7": "scrypt", "y": "yescrypt",
                 "gy": "gost-yescrypt", "sha1": "sha1", "md5": "sun-md5"}


def _password_state(field):
    """(state, scheme, lock) of a password field, without passing the hash on:
    state is set, empty, locked or disabled; lock is "!" (Linux passwd -l),
    "*LOCKED*" (FreeBSD pw lock) or ""."""
    if field is None:
        return "unknown", "", ""
    if field == "":
        return "empty", "", ""
    lock = ""
    if field.startswith("*LOCKED*"):
        lock, field = "*LOCKED*", field[len("*LOCKED*"):]
    elif field.startswith("!"):
        lock, field = "!", field.lstrip("!")
    if field in ("", "*", "x", "*NP*", "NP") or field.startswith("*"):
        return ("locked" if lock else "disabled"), "", lock
    if field.startswith("$"):
        scheme = _HASH_SCHEMES.get(field.split("$")[1], "unknown")
    elif field.startswith("_"):
        scheme = "bsdi-des"
    elif len(field) == 13:
        scheme = "des"
    else:
        scheme = "unknown"
    return ("locked" if lock else "set"), scheme, lock


def _shadow_entries():
    """{user: {password, changed, max_days, inactive_days, expires}} from
    /etc/shadow (Linux) or /etc/master.passwd (FreeBSD); times in epoch seconds."""
    out = {}
    day = 86400

    def num(v):
        try:
            return int(v)
        except ValueError:
            return None

    if os.path.exists("/etc/master.passwd"):
        with open("/etc/master.passwd", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.rstrip("\n").split(":")
                if len(p) < 10 or line.startswith("#"):
                    continue
                change, expire = num(p[5]), num(p[6])
                out[p[0]] = {"password": p[1], "changed": None, "max_days": None, "inactive_days": None,
                             "password_expires": change or None, "expires": expire or None}
        return out
    with open("/etc/shadow", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split(":")
            if len(p) < 8:
                continue
            last, mx, inactive, expire = num(p[2]), num(p[4]), num(p[6]), num(p[7])
            out[p[0]] = {"password": p[1],
                         "changed": last * day if last else None,
                         "max_days": mx if mx is not None and mx < 99999 else None,
                         "inactive_days": inactive,
                         "password_expires": (last + mx) * day if last and mx is not None and mx < 99999 else None,
                         "expires": expire * day if expire else None}
    return out


def _login_shells():
    try:
        with open("/etc/shells", encoding="utf-8", errors="replace") as f:
            return {l.strip() for l in f if l.strip() and not l.startswith("#")}
    except OSError:
        return None


def op_accounts_audit(req):
    """Every account's login facts (needs root): shell, password state and
    scheme (never the hash), password and account expiry, groups, the number
    of authorized keys, and sshd's login settings."""
    import grp
    import pwd
    import time
    if os.geteuid() != 0:
        raise ValueError("auditing login accounts needs a superuser connection")
    shadow = _shadow_entries()
    shells = _login_shells()
    patterns = _sshd_keys_settings()[0]
    config, source = _sshd_config()
    members = {}
    for g in grp.getgrall():
        for m in g.gr_mem:
            members.setdefault(m, set()).add(g.gr_name)
    gid_names = {g.gr_gid: g.gr_name for g in grp.getgrall()}

    accounts, seen = [], set()
    for pw in pwd.getpwall():
        if pw.pw_name in seen:
            continue
        seen.add(pw.pw_name)
        sh = shadow.get(pw.pw_name, {})
        state, scheme, lock = _password_state(sh.get("password", pw.pw_passwd if pw.pw_passwd not in ("x", "*") else None))
        # An empty shell field means /bin/sh (login, sshd and su all treat it so).
        shell = pw.pw_shell or "/bin/sh"
        base = os.path.basename(shell)
        if shells is None:  # no /etc/shells: only what is recognisably a shell
            shell_ok = base.endswith("sh") or base in ("fish", "nu", "xonsh", "elvish")
        else:
            shell_ok = shell in shells or not pw.pw_shell
        shell_ok = shell_ok and base not in ("nologin", "false", "true")
        keys = 0
        for pattern in patterns:
            path = _expand_keys_pattern(pattern, pw)
            try:
                with open(path, "rb") as f:
                    for line in f.read(MAX_KEYS_FILE).split(b"\n"):
                        line = line.strip()
                        if line and not line.startswith(b"#"):
                            keys += 1
            except (IOError, OSError):
                pass
        groups = set(members.get(pw.pw_name, set()))
        if pw.pw_gid in gid_names:
            groups.add(gid_names[pw.pw_gid])
        accounts.append({"user": pw.pw_name, "uid": pw.pw_uid, "gid": pw.pw_gid, "gecos": pw.pw_gecos,
                         "home": pw.pw_dir, "shell": shell, "shell_ok": shell_ok,
                         "password": state, "scheme": scheme, "lock": lock,
                         "changed": sh.get("changed"), "max_days": sh.get("max_days"),
                         "password_expires": sh.get("password_expires"), "expires": sh.get("expires"),
                         "groups": sorted(groups), "keys": keys})
    wanted = ("passwordauthentication", "kbdinteractiveauthentication", "challengeresponseauthentication",
              "pubkeyauthentication", "usepam", "permitrootlogin", "permitemptypasswords", "allowusers",
              "allowgroups", "denyusers", "denygroups", "authenticationmethods")
    return {"accounts": accounts, "now": int(time.time()), "sshd_source": source,
            "sshd": {k: config[k] for k in wanted if k in config}, "system": platform.system()}



# ---------------------------------------------------------------- storage

# Filesystems that hold no storage of their own (or, like squashfs snap images,
# are read-only and always full): left out.
_PSEUDO_FS = {"proc", "sysfs", "cgroup", "cgroup2", "devpts", "securityfs", "pstore", "debugfs", "tracefs",
              "configfs", "fusectl", "mqueue", "hugetlbfs", "bpf", "autofs", "binfmt_misc", "efivarfs",
              "rpc_pipefs", "nsfs", "selinuxfs", "devfs", "fdescfs", "procfs", "linprocfs", "linsysfs",
              "squashfs", "nullfs", "fuse.portal", "fuse.gvfsd-fuse", "ramfs", "devtmpfs"}

_SBIN = ("/sbin", "/usr/sbin", "/usr/local/sbin", "/bin", "/usr/bin", "/usr/local/bin")


def _find_tool(name):
    for d in os.environ.get("PATH", "").split(os.pathsep) + list(_SBIN):
        path = os.path.join(d, name)
        if d and os.access(path, os.X_OK):
            return path
    return None


def _tool_output(argv, timeout=20):
    """(stdout, error): error is None on success, else why it failed."""
    tool = _find_tool(argv[0])
    if not tool:
        return None, "not installed"
    env = dict(os.environ, LC_ALL="C")
    try:
        proc = subprocess.Popen([tool] + argv[1:], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env, start_new_session=True)
    except OSError as e:
        return None, str(e)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc)
        proc.communicate()
        return None, "timed out"
    if proc.returncode != 0:
        lines = [l for l in err.decode("utf-8", "replace").splitlines()
                 if l.strip() and not l.strip().startswith("WARNING: Running as a non-root user")]
        return None, (lines[0].strip() if lines else "exit status %d" % proc.returncode)
    return out.decode("utf-8", "replace"), None


def _unescape_mount(s):
    # mountinfo and fstab escape space, tab, newline and backslash as \ooo
    out, i = "", 0
    while i < len(s):
        if s[i] == "\\" and len(s[i + 1:i + 4]) == 3 and s[i + 1:i + 4].isdigit():
            out += chr(int(s[i + 1:i + 4], 8))
            i += 4
        else:
            out += s[i]
            i += 1
    return out


def _mounts():
    """Mounted filesystems: source, target, fstype, options, and on Linux the
    device number and the root of the mount within its filesystem (binds)."""
    mounts = []
    try:
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as f:
            for line in f:
                left, _, right = line.rstrip("\n").partition(" - ")
                a, b = left.split(" "), right.split(" ")
                if len(a) < 6 or len(b) < 2:
                    continue
                mounts.append({"dev": a[2], "root": _unescape_mount(a[3]), "target": _unescape_mount(a[4]),
                               "options": a[5], "fstype": b[0], "source": _unescape_mount(b[1])})
        return mounts
    except (IOError, OSError):
        pass
    out, _ = _tool_output(["mount", "-p"])
    for line in (out or "").splitlines():
        p = line.split()
        if len(p) >= 4:
            mounts.append({"source": _unescape_mount(p[0]), "target": _unescape_mount(p[1]), "fstype": p[2],
                           "options": p[3], "root": "/", "dev": ""})
    return mounts


def _statvfs_all(targets, timeout=5.0):
    """statvfs of each path, in threads, so a hung network mount can't hold
    the agent up: {path: dict or None (not responding) or str (error)}."""
    import time
    results = {}
    lock = threading.Lock()

    def one(path):
        try:
            st = os.statvfs(path)
            r = {"size": st.f_blocks * st.f_frsize, "used": (st.f_blocks - st.f_bfree) * st.f_frsize,
                 "avail": st.f_bavail * st.f_frsize, "files": st.f_files, "files_free": st.f_ffree}
        except OSError as e:
            r = e.strerror or str(e)
        with lock:
            results[path] = r

    threads = []
    for path in targets:
        t = threading.Thread(target=one, args=(path,))
        t.daemon = True
        t.start()
        threads.append(t)
    deadline = time.time() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    with lock:
        return {p: results.get(p) for p in targets}


def _zpool_status(text):
    """Pools from `zpool status -P`: name, state, status/action lines, scan,
    errors, and the device tree [{name, state, read, write, cksum, note, children}]."""
    pools, pool, stack, in_config = [], None, [], False
    for raw in text.splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        key, sep, value = stripped.partition(":")
        if not in_config and sep and key in ("pool", "state", "status", "action", "scan", "errors", "see"):
            if key == "pool":
                pool = {"name": value.strip(), "state": "", "status": "", "scan": "", "errors": "", "config": []}
                pools.append(pool)
            elif pool is not None and key in pool:
                pool[key] = value.strip()
            continue
        if pool is None:
            continue
        if stripped == "config:":
            in_config, stack = True, []
            continue
        if not in_config:
            continue
        if stripped.startswith("errors:"):
            pool["errors"] = stripped.partition(":")[2].strip()
            in_config = False
            continue
        if not stripped or stripped.startswith("NAME"):
            continue
        body = line.lstrip("\t")
        depth = (len(body) - len(body.lstrip(" "))) // 2
        p = stripped.split(None, 5)
        node = {"name": p[0], "state": p[1] if len(p) > 1 else "", "children": []}
        if len(p) >= 5:
            node.update({"read": p[2], "write": p[3], "cksum": p[4], "note": p[5] if len(p) > 5 else ""})
        else:
            node["note"] = " ".join(p[2:])
        if node["name"].startswith("/dev/"):
            try:
                node["dev"] = os.path.realpath(node["name"])[len("/dev/"):]
            except OSError:
                pass
            node["name"] = node["name"][len("/dev/"):]
        del stack[depth:]
        (stack[-1]["children"] if stack else pool["config"]).append(node)
        stack.append(node)
    return pools


def _lvm_report(command, fields):
    out, err = _tool_output([command, "--reportformat", "json", "--units", "b", "--nosuffix", "-o", fields])
    if err:
        return None, err
    try:
        report = json.loads(out)["report"][0]
        return next(iter(v for v in report.values())), None
    except (ValueError, KeyError, IndexError, StopIteration):
        return None, "unexpected output"


def op_storage(req):
    """Mounted filesystems with their usage, block devices (lsblk on Linux,
    GEOM on FreeBSD), ZFS pools and datasets, and LVM; each part says why it
    is missing if it is."""
    result = {"system": platform.system(), "errors": {}}
    mounts = [m for m in _mounts() if m["fstype"] not in _PSEUDO_FS]
    usage = _statvfs_all(sorted({m["target"] for m in mounts}))
    for m in mounts:
        u = usage.get(m["target"])
        if isinstance(u, dict):
            m.update(u)
        else:
            m["error"] = "not responding" if u is None else u
        # The kernel's name for the device ("dm-1" for /dev/mapper/vg-root,
        # "gpt/rootfs" on FreeBSD), to find it among the block devices.
        if m["source"].startswith("/dev/"):
            try:
                m["kname"] = os.path.realpath(m["source"])[len("/dev/"):]
            except OSError:
                m["kname"] = m["source"][len("/dev/"):]
    result["mounts"] = mounts

    if result["system"] == "Linux":
        out, err = _tool_output(["lsblk", "-J", "-b", "-o",
                                 "NAME,KNAME,MAJ:MIN,TYPE,SIZE,FSTYPE,LABEL,MOUNTPOINT,MODEL,RO,ROTA,TRAN"])
        if err:
            result["errors"]["lsblk"] = err
        else:
            try:
                result["lsblk"] = json.loads(out).get("blockdevices", [])
            except ValueError:
                result["errors"]["lsblk"] = "unexpected output"
    else:
        out, err = _tool_output(["sysctl", "-n", "kern.geom.conftxt"])
        if err:
            result["errors"]["geom"] = err
        else:
            geom = []
            for line in out.splitlines():
                p = line.split()
                if len(p) < 5 or not p[0].isdigit():
                    continue
                attrs = dict(zip(p[5::2], p[6::2]))
                geom.append({"depth": int(p[0]), "class": p[1], "name": p[2], "size": int(p[3]),
                             "sector": int(p[4]), "type": attrs.get("ty", ""), "scheme": attrs.get("xs", "")})
            result["geom"] = geom

    if _find_tool("zpool"):
        out, err = _tool_output(["zpool", "list", "-Hp", "-o", "name,size,alloc,free,frag,cap,health"])
        if err:
            result["errors"]["zpool"] = err
        else:
            pools = []
            for line in out.splitlines():
                p = line.split("\t")
                if len(p) >= 7:
                    pools.append(dict(zip(("name", "size", "alloc", "free", "frag", "cap", "health"), p)))
            status, err = _tool_output(["zpool", "status", "-P"])
            byname = {s["name"]: s for s in _zpool_status(status or "")}
            for pool in pools:
                pool["status"] = byname.get(pool["name"], {})
            result["zpools"] = pools
            out, err = _tool_output(["zfs", "list", "-Hp", "-t", "filesystem,volume", "-o",
                                     "name,type,used,avail,refer,quota,refquota,reservation,volsize,"
                                     "mountpoint,mounted,compressratio"])
            if err:
                result["errors"]["zfs"] = err
            else:
                keys = ("name", "type", "used", "avail", "refer", "quota", "refquota", "reservation", "volsize",
                        "mountpoint", "mounted", "compressratio")
                result["datasets"] = [dict(zip(keys, line.split("\t"))) for line in out.splitlines()
                                      if line.count("\t") >= len(keys) - 1]

    if _find_tool("vgs"):
        vgs, err = _lvm_report("vgs", "vg_name,vg_size,vg_free,pv_count,lv_count,vg_attr")
        if err:
            result["errors"]["lvm"] = err
        else:
            result["vgs"] = vgs
            result["lvs"], _ = _lvm_report("lvs", "lv_name,vg_name,lv_size,lv_attr,pool_lv,origin,data_percent,"
                                                  "metadata_percent,lv_kernel_major,lv_kernel_minor,segtype")
            result["pvs"], _ = _lvm_report("pvs", "pv_name,vg_name,pv_size,pv_free,dev_size")
    return result


# ---------------------------------------------------------------- containers

def _is_podman_shim(path):
    """podman-docker installs a `docker` that is podman: list it once."""
    try:
        if "podman" in os.path.basename(os.path.realpath(path)):
            return True
        with open(path, "rb") as f:
            head = f.read(4096)
        return head.startswith(b"#!") and b"podman" in head
    except (IOError, OSError):
        return False


def _docker_labels(text):
    labels = {}
    for part in (text or "").split(","):
        k, sep, v = part.partition("=")
        if sep:
            labels[k] = v
    return labels


def _podman_ports(ports):
    out = []
    for p in ports or []:
        if not isinstance(p, dict):
            continue
        host, cport, hport = p.get("host_ip") or "", p.get("container_port"), p.get("host_port")
        rng = int(p.get("range") or 1)
        proto = p.get("protocol") or "tcp"
        if cport is None:
            continue
        cpart = str(cport) if rng <= 1 else "%s-%s" % (cport, int(cport) + rng - 1)
        if hport:
            hpart = str(hport) if rng <= 1 else "%s-%s" % (hport, int(hport) + rng - 1)
            out.append("%s%s->%s/%s" % (host + ":" if host else "", hpart, cpart, proto))
        else:
            out.append("%s/%s" % (cpart, proto))
    return ", ".join(out)


def _container(runtime, c):
    """One container, the same shape from docker's and podman's listings."""
    if runtime == "podman":
        names = c.get("Names") or []
        command = c.get("Command") or []
        labels = c.get("Labels") or {}
        created = c.get("CreatedAt") or ""
        if not created and c.get("Created"):
            import time
            created = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(c["Created"])))
        return {"id": (c.get("Id") or c.get("ID") or "")[:12],
                "name": names[0] if isinstance(names, list) and names else str(names),
                "image": c.get("Image") or "",
                "command": " ".join(command) if isinstance(command, list) else str(command),
                "created": created, "state": (c.get("State") or "").lower(), "status": c.get("Status") or "",
                "ports": _podman_ports(c.get("Ports")),
                "project": labels.get("com.docker.compose.project") or labels.get("io.podman.compose.project") or "",
                "pod": c.get("PodName") or ""}
    labels = _docker_labels(c.get("Labels"))
    return {"id": (c.get("ID") or "")[:12], "name": c.get("Names") or "", "image": c.get("Image") or "",
            "command": (c.get("Command") or "").strip('"'), "created": c.get("CreatedAt") or "",
            "state": (c.get("State") or "").lower(), "status": c.get("Status") or "",
            "ports": c.get("Ports") or "", "project": labels.get("com.docker.compose.project", ""), "pod": ""}


def op_containers(req):
    """The containers of docker and podman, running or not, for the account
    the agent runs as (podman is per user; docker needs its group or root)."""
    import pwd
    runtimes = []
    for name in ("docker", "podman"):
        tool = _find_tool(name)
        if not tool or (name == "docker" and _is_podman_shim(tool)):
            continue
        rt = {"name": name, "containers": []}
        if name == "docker":
            out, err = _tool_output([name, "ps", "-a", "--no-trunc", "--format", "{{json .}}"], timeout=30)
        else:
            out, err = _tool_output([name, "ps", "-a", "--format", "json"], timeout=30)
        if err:
            rt["error"] = err
        else:
            try:
                if name == "docker":
                    items = [json.loads(l) for l in out.splitlines() if l.strip()]
                else:
                    items = json.loads(out) if out.strip() else []
                rt["containers"] = [_container(name, c) for c in items if isinstance(c, dict)]
            except ValueError:
                rt["error"] = "unexpected output from %s ps" % name
        runtimes.append(rt)
    try:
        user = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        user = str(os.geteuid())
    return {"runtimes": runtimes, "user": user}


# ---------------------------------------------------------------- network

def _prefix_from_netmask(mask):
    try:
        return bin(int(mask, 16) if mask.startswith("0x") else
                   sum(int(o) << (24 - 8 * i) for i, o in enumerate(mask.split(".")))).count("1")
    except ValueError:
        return None


def _linux_interfaces():
    out, err = _tool_output(["ip", "-j", "-d", "addr", "show"])
    if err:
        return None, err
    try:
        links = json.loads(out)
    except ValueError:
        return None, "unexpected output from ip (iproute2 too old for -j?)"
    result = []
    for l in links:
        info = l.get("linkinfo") or {}
        data = info.get("info_data") or {}
        kind = info.get("info_kind") or ""
        if not kind:
            kind = {"loopback": "loopback", "ether": "ethernet", "none": "tun"}.get(l.get("link_type"),
                                                                                     l.get("link_type") or "")
        flags = l.get("flags") or []
        state = (l.get("operstate") or "").lower()
        if "UP" not in flags:
            state = "down (disabled)"
        elif state in ("down", "lowerlayerdown") or "NO-CARRIER" in flags:
            state = "no carrier"
        elif state == "unknown":
            state = "up"
        iface = {"name": l.get("ifname", ""), "kind": kind, "state": state, "mtu": l.get("mtu"),
                 "mac": l.get("address", "") if l.get("link_type") == "ether" else "",
                 "master": l.get("master", ""), "parent": l.get("link", "") if kind in ("vlan", "macvlan") else "",
                 "description": l.get("ifalias", ""), "addresses": []}
        if kind == "vlan" and "id" in data:
            iface["vlan"] = data["id"]
        for key in ("local", "remote", "group"):
            if data.get(key):
                iface["tunnel_" + ("remote" if key == "group" else key)] = data[key]
        if kind in ("vxlan", "geneve") and data.get("id") is not None:
            iface["vni"] = data["id"]
        for a in l.get("addr_info") or []:
            if a.get("local"):
                iface["addresses"].append({"family": "inet6" if a.get("family") == "inet6" else "inet",
                                           "address": a["local"], "prefix": a.get("prefixlen")})
        result.append(iface)
    return result, None


def _freebsd_interfaces(text):
    """`ifconfig -a`, in the same shape as on Linux."""
    result, cur = [], None
    for line in text.splitlines():
        if line and not line[0].isspace():
            name, _, rest = line.partition(": ")
            flags = rest[rest.find("<") + 1:rest.find(">")].split(",") if "<" in rest else []
            mtu = None
            if " mtu " in rest:
                try:
                    mtu = int(rest.split(" mtu ")[1].split()[0])
                except ValueError:
                    pass
            cur = {"name": name, "kind": "", "state": "up" if "UP" in flags else "down (disabled)", "mtu": mtu,
                   "mac": "", "master": "", "parent": "", "description": "", "addresses": [], "members": [],
                   "groups": [], "loopback": "LOOPBACK" in flags}
            result.append(cur)
            continue
        if cur is None:
            continue
        p = line.split()
        if not p:
            continue
        key = p[0]
        if key == "inet" and len(p) >= 2:
            prefix = _prefix_from_netmask(p[p.index("netmask") + 1]) if "netmask" in p else None
            cur["addresses"].append({"family": "inet", "address": p[1], "prefix": prefix})
        elif key == "inet6" and len(p) >= 2:
            prefix = int(p[p.index("prefixlen") + 1]) if "prefixlen" in p else None
            cur["addresses"].append({"family": "inet6", "address": p[1].split("%")[0], "prefix": prefix})
        elif key in ("ether", "hwaddr") and len(p) >= 2 and not cur["mac"]:
            cur["mac"] = p[1]
        elif key == "groups:":
            cur["groups"] = p[1:]
        elif key == "member:" and len(p) >= 2:
            cur["members"].append(p[1])
        elif key == "laggport:" and len(p) >= 2:
            cur["members"].append(p[1])
        elif key == "status:" and len(p) >= 2 and cur["state"] == "up":
            cur["state"] = "up" if p[1] == "active" else "no carrier" if p[1] == "no" else " ".join(p[1:])
        elif key == "description:":
            cur["description"] = line.split("description:", 1)[1].strip()
        elif key == "tunnel" and "-->" in p:
            i = p.index("-->")
            cur["tunnel_local"], cur["tunnel_remote"] = p[i - 1], p[i + 1]
        elif key == "vlan:" and len(p) >= 2:
            cur["vlan"] = int(p[1]) if p[1].isdigit() else p[1]
            if "interface:" in p:
                cur["parent"] = p[p.index("interface:") + 1]
        elif key == "vxlan" and "vni" in p:
            cur["vni"] = p[p.index("vni") + 1]
            if "remote" in p:
                cur["tunnel_remote"] = p[p.index("remote") + 1].split(":")[0]
            if "local" in p:
                cur["tunnel_local"] = p[p.index("local") + 1].split(":")[0]
    kinds = ("bridge", "lagg", "vlan", "gif", "gre", "wg", "tun", "tap", "epair", "vxlan", "lo", "pflog", "pfsync",
             "enc", "bridge", "carp", "ovpns", "ovpnc", "ng")
    names = {i["name"]: i for i in result}
    for i in result:
        kind = next((g for g in i["groups"] if g in kinds), "")
        if not kind:
            base = i["name"].rstrip("0123456789").rstrip("ab") if i["name"].startswith("epair") else \
                i["name"].rstrip("0123456789")
            kind = base if base in kinds else ("loopback" if i["loopback"] else "ethernet" if i["mac"] else base)
        i["kind"] = {"lo": "loopback", "wg": "wireguard", "lagg": "bond", "gif": "gif", "epair": "veth"}.get(kind, kind)
        for m in i["members"]:
            if m in names:
                names[m]["master"] = i["name"]
        del i["loopback"]
    return result


def _ovs():
    """Open vSwitch bridges with their ports, and each interface's type and
    options (remote_ip of a tunnel port, peer of a patch port)."""
    out, err = _tool_output(["ovs-vsctl", "list-br"])
    if err:
        return None, err
    bridges = []
    for br in out.split():
        ports, _ = _tool_output(["ovs-vsctl", "list-ports", br])
        bridges.append({"name": br, "ports": (ports or "").split()})
    out, err = _tool_output(["ovs-vsctl", "-f", "json", "-d", "bare", "--columns=name,type,options",
                             "list", "Interface"])
    interfaces = {}
    if not err:
        try:
            for row in json.loads(out).get("data", []):
                name, typ, options = row[0], row[1], row[2]
                opts = {}
                if isinstance(options, list) and len(options) == 2 and options[0] == "map":
                    opts = {k: v for k, v in options[1]}
                interfaces[name] = {"type": typ if isinstance(typ, str) else "", "options": opts}
        except (ValueError, IndexError, TypeError):
            pass
    return {"bridges": bridges, "interfaces": interfaces}, None


def _wireguard():
    """WireGuard interfaces and peers from `wg show all dump`, without the
    private key (nor preshared keys)."""
    out, err = _tool_output(["wg", "show", "all", "dump"])
    if err:
        return None, err
    ifaces = {}
    for line in out.splitlines():
        p = line.split("\t")
        if len(p) == 5:  # interface: name, private key, public key, listen port, fwmark
            ifaces[p[0]] = {"public_key": p[2], "listen_port": p[3], "peers": []}
        elif len(p) >= 9 and p[0] in ifaces:  # peer: ..., public, preshared, endpoint, ips, handshake, rx, tx, keepalive
            ifaces[p[0]]["peers"].append({
                "public_key": p[1], "endpoint": "" if p[3] == "(none)" else p[3],
                "allowed_ips": "" if p[4] == "(none)" else p[4],
                "latest_handshake": int(p[5]) if p[5].isdigit() else 0,
                "rx": int(p[6]) if p[6].isdigit() else 0, "tx": int(p[7]) if p[7].isdigit() else 0})
    return ifaces, None


def op_network(req):
    """Interfaces with their kind, state, addresses and relations (bridge,
    bond, vlan parent, tunnel endpoints), Open vSwitch, WireGuard peers and
    the default routes."""
    import time
    result = {"system": platform.system(), "now": int(time.time()), "errors": {}, "routes": []}
    if result["system"] == "Linux":
        ifaces, err = _linux_interfaces()
        if err:
            result["errors"]["ip"] = err
        for fam in ("-4", "-6"):
            out, rerr = _tool_output(["ip", "-j", fam, "route", "show", "default"])
            try:
                for r in json.loads(out) if out and not rerr else []:
                    result["routes"].append({"family": "inet6" if fam == "-6" else "inet",
                                             "gateway": r.get("gateway", ""), "dev": r.get("dev", "")})
            except ValueError:
                pass
    else:
        out, err = _tool_output(["ifconfig", "-a"])
        ifaces = _freebsd_interfaces(out) if not err else None
        if err:
            result["errors"]["ifconfig"] = err
        for fam in ("inet", "inet6"):
            out, rerr = _tool_output(["netstat", "-rn", "-f", fam])
            for line in (out or "").splitlines():
                p = line.split()
                if len(p) >= 4 and p[0] == "default":
                    result["routes"].append({"family": fam, "gateway": p[1], "dev": p[3]})
    result["interfaces"] = ifaces or []
    if _find_tool("ovs-vsctl"):
        ovs, err = _ovs()
        if err:
            result["errors"]["ovs"] = err
        else:
            result["ovs"] = ovs
    if _find_tool("wg") and any(i["kind"] == "wireguard" for i in result["interfaces"]):
        wg, err = _wireguard()
        if err:
            result["errors"]["wireguard"] = err
        else:
            result["wireguard"] = wg
    return result


# ---------------------------------------------------------------- glusterfs

def _own_addresses():
    """This host's addresses (not loopback, not link-local)."""
    if platform.system() == "Linux":
        ifaces, _ = _linux_interfaces()
    else:
        out, err = _tool_output(["ifconfig", "-a"])
        ifaces = _freebsd_interfaces(out) if not err else []
    addrs = []
    for i in ifaces or []:
        if i.get("kind") == "loopback":
            continue
        for a in i.get("addresses", []):
            ad = a.get("address", "")
            if ad and not ad.lower().startswith("fe80") and not ad.startswith("127.") and ad != "::1":
                addrs.append(ad)
    return addrs


def _resolve(name):
    """Addresses `name` resolves to here (as this host's programs see it)."""
    import socket
    try:
        return sorted({ai[4][0] for ai in socket.getaddrinfo(name, None)})
    except (socket.gaierror, UnicodeError, OSError):
        return []


def _gluster_source(source):
    """"h1,h2:/vol" -> (["h1", "h2"], "vol")."""
    servers, _, vol = source.rpartition(":")
    return [s for s in servers.split(",") if s], vol.lstrip("/")


def _fstab_backup_servers(target):
    try:
        with open("/etc/fstab", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 4 and not p[0].startswith("#") and _unescape_mount(p[1]) == target:
                    for opt in p[3].split(","):
                        k, _, v = opt.partition("=")
                        if k in ("backup-volfile-servers", "backupvolfile-server"):
                            return [s for s in v.split(":") if s]
    except (IOError, OSError):
        pass
    return []


def _gluster_processes():
    """Running glusterd and brick processes (glusterfsd), from their command
    lines, which anyone may read."""
    procs = []
    entries = []
    if os.path.isdir("/proc/self"):
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            try:
                with open("/proc/%s/cmdline" % pid, "rb") as f:
                    args = [a.decode("utf-8", "replace") for a in f.read().split(b"\0") if a]
            except (IOError, OSError):
                continue
            entries.append((int(pid), args))
    else:
        out, _ = _tool_output(["ps", "-axww", "-o", "pid=,args="])
        for line in (out or "").splitlines():
            p = line.split()
            if len(p) >= 2 and p[0].isdigit():
                entries.append((int(p[0]), p[1:]))
    for pid, args in entries:
        if not args:
            continue
        exe = os.path.basename(args[0])
        if exe == "glusterd":
            procs.append({"pid": pid, "kind": "glusterd"})
        elif exe == "glusterfsd" and "--brick-name" in args:
            def opt(name):
                return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else ""
            volfile = opt("--volfile-id")
            procs.append({"pid": pid, "kind": "brick", "host": opt("-s"), "path": opt("--brick-name"),
                          "volume": volfile.split(".")[0] if volfile else "", "port": opt("--brick-port")})
    return procs


def _gluster_layout(base="/var/lib/glusterd/vols"):
    """Each volume's bricks from glusterd's directory names (readable without
    root): bricks/<host>:<path with / as ->."""
    vols = []
    try:
        names = sorted(os.listdir(base))
    except (IOError, OSError):
        return vols
    for v in names:
        try:
            bricks = sorted(os.listdir(os.path.join(base, v, "bricks")))
        except (IOError, OSError):
            continue
        entries = []
        for b in bricks:
            host, sep, enc = b.partition(":")
            if sep:
                # glusterd writes / as -: a - of the path's own can't be told apart.
                entries.append({"host": host, "path": enc.replace("-", "/")})
        vols.append({"name": v, "bricks": entries})
    return vols


def _gluster_volume_info(text):
    vols, cur, section = [], None, None
    for line in text.splitlines():
        s = line.strip()
        key, sep, value = s.partition(":")
        value = value.strip()
        if key == "Volume Name":
            cur = {"name": value, "bricks": [], "options": {}}
            vols.append(cur)
            section = None
            continue
        if cur is None or not s:
            continue
        if s == "Bricks:":
            section = "bricks"
        elif s == "Options Reconfigured:":
            section = "options"
        elif section == "bricks" and key.startswith("Brick") and key[5:].isdigit():
            arbiter = value.endswith("(arbiter)")
            if arbiter:
                value = value[:-len("(arbiter)")].strip()
            host, _, path = value.partition(":")
            cur["bricks"].append({"host": host, "path": path, "arbiter": arbiter})
        elif section == "options" and sep:
            cur["options"][key] = value
        elif key in ("Type", "Volume ID", "Status", "Number of Bricks", "Transport-type", "Snapshot Count"):
            cur[{"Type": "type", "Volume ID": "id", "Status": "status", "Number of Bricks": "layout",
                 "Transport-type": "transport", "Snapshot Count": "snapshots"}[key]] = value
    return vols


def _gluster_peer_status(text):
    peers, cur, others = [], None, False
    for line in text.splitlines():
        s = line.strip()
        key, sep, value = s.partition(":")
        if key == "Hostname":
            cur = {"hostname": value.strip(), "other_names": []}
            peers.append(cur)
            others = False
        elif cur is None:
            continue
        elif key == "Uuid":
            cur["uuid"] = value.strip()
        elif key == "State":
            cur["state"] = value.strip()
        elif s == "Other names:":
            others = True
        elif others and s:
            cur["other_names"].append(s)
    return peers


def _gluster_volume_status(text):
    """Brick and daemon lines of `gluster volume status`; long brick names
    wrap onto the next line."""
    vols, cur, pending = [], None, None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Status of volume:"):
            cur = {"name": s.split(":", 1)[1].strip(), "processes": []}
            vols.append(cur)
            continue
        if cur is None or not s or s.startswith("-") or s.startswith("Gluster process") or \
                s.startswith("Task Status") or s.startswith("There are no"):
            pending = None
            continue
        if pending is not None:
            s = pending + s  # wrapped in the middle of the brick's name
            pending = None
        p = s.split()
        if len(p) < 5 or p[-2] not in ("Y", "N"):
            pending = s  # wrapped
            continue
        name = " ".join(p[:-4])
        proc = {"name": name, "port": p[-4], "online": p[-2] == "Y", "pid": p[-1]}
        if name.startswith("Brick "):
            host, _, path = name[len("Brick "):].partition(":")
            proc.update({"kind": "brick", "host": host, "path": path})
        else:
            proc["kind"] = "daemon"
        cur["processes"].append(proc)
    return vols


def _gluster_heal(text):
    """`gluster volume heal VOL info summary`: per brick, entries pending heal and in split-brain."""
    bricks, cur = [], None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Brick "):
            host, _, path = s[len("Brick "):].partition(":")
            cur = {"host": host, "path": path}
            bricks.append(cur)
        elif cur is not None and ":" in s:
            k, _, v = s.partition(":")
            v = v.strip()
            key = {"Status": "status", "Number of entries in heal pending": "pending",
                   "Number of entries in split-brain": "split_brain",
                   "Number of entries possibly healing": "healing"}.get(k.strip())
            if key:
                cur[key] = int(v) if v.isdigit() else v
    return bricks


def _entry_problems(path, timeout=10.0, limit=10000):
    """The entries at the top of a mount that can't be looked at (split-brain,
    a brick gone: "Transport endpoint is not connected", "Input/output
    error"), in a thread so a hung mount can't hold the agent up."""
    import errno as errno_mod
    import time
    result = {"problems": [], "checked": 0, "done": False}

    def run():
        try:
            with os.scandir(path) as it:
                for entry in it:
                    if result["checked"] >= limit:
                        result["truncated"] = True
                        break
                    result["checked"] += 1
                    try:
                        os.lstat(entry.path)
                    except OSError as e:
                        result["problems"].append({"name": entry.name,
                                                   "errno": errno_mod.errorcode.get(e.errno, str(e.errno)),
                                                   "error": e.strerror or str(e)})
        except OSError as e:
            result["error"] = e.strerror or str(e)
        result["done"] = True

    t = threading.Thread(target=run)
    t.daemon = True
    t.start()
    t.join(timeout)
    out = {"problems": list(result["problems"]), "checked": result["checked"]}
    if not result["done"]:
        out["incomplete"] = "the listing didn't finish in %d s" % timeout
    for k in ("error", "truncated"):
        if k in result:
            out[k] = result[k]
    return out


def _gluster_split_brain(text):
    """`gluster volume heal VOL info split-brain`: per brick, the entries listed."""
    bricks, cur = [], None
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Brick "):
            host, _, path = s[len("Brick "):].partition(":")
            cur = {"host": host, "path": path, "entries": []}
            bricks.append(cur)
        elif cur is not None and (s.startswith("/") or s.startswith("<gfid:")):
            cur["entries"].append(s)
    return bricks


def op_glusterfs(req):
    """GlusterFS as this host takes part: the volumes it mounts (and what the
    servers' names resolve to here), and, if it is a server, its bricks,
    the volume layout, and with root the gluster CLI's view of volumes,
    peers, brick status and heal."""
    import socket
    result = {"hostname": socket.gethostname(), "fqdn": socket.getfqdn(), "addresses": _own_addresses(),
              "errors": {}}
    mounts = [m for m in _mounts() if m["fstype"] in ("fuse.glusterfs", "glusterfs")]
    usage = _statvfs_all([m["target"] for m in mounts])
    result["mounts"] = []
    for m in mounts:
        servers, vol = _gluster_source(m["source"])
        backup = _fstab_backup_servers(m["target"])
        entry = {"source": m["source"], "target": m["target"], "servers": servers, "volume": vol,
                 "backup_servers": backup, "resolved": {s: _resolve(s) for s in servers + backup}}
        u = usage.get(m["target"])
        if isinstance(u, dict):
            entry.update(u)
            entry["entries"] = _entry_problems(m["target"])
        else:
            entry["error"] = "not responding" if u is None else u
        result["mounts"].append(entry)

    procs = _gluster_processes()
    layout = _gluster_layout()
    if any(p["kind"] == "glusterd" for p in procs) or layout:
        server = {"glusterd": any(p["kind"] == "glusterd" for p in procs),
                  "bricks": [p for p in procs if p["kind"] == "brick"], "layout": layout}
        usage = _statvfs_all([b["path"] for b in server["bricks"]])
        for b in server["bricks"]:
            u = usage.get(b["path"])
            if isinstance(u, dict):
                b.update(u)
        names = {b["host"] for v in layout for b in v["bricks"]}
        if os.geteuid() == 0 and _find_tool("gluster"):
            out, err = _tool_output(["gluster", "--mode=script", "volume", "info"], timeout=30)
            if err:
                result["errors"]["gluster"] = err
            else:
                server["volumes"] = _gluster_volume_info(out)
                out, err = _tool_output(["gluster", "--mode=script", "peer", "status"], timeout=30)
                server["peers"] = _gluster_peer_status(out or "") if not err else []
                out, err = _tool_output(["gluster", "--mode=script", "volume", "status", "all"], timeout=30)
                server["status"] = _gluster_volume_status(out or "") if not err else []
                server["heal"] = {}
                for v in server["volumes"]:
                    names.update(b["host"] for b in v["bricks"])
                    if v.get("status") == "Started":
                        out, err = _tool_output(["gluster", "--mode=script", "volume", "heal", v["name"],
                                                 "info", "summary"], timeout=30)
                        if not err:
                            server["heal"][v["name"]] = _gluster_heal(out)
                        out, err = _tool_output(["gluster", "--mode=script", "volume", "heal", v["name"],
                                                 "info", "split-brain"], timeout=30)
                        if not err:
                            server.setdefault("split_brain", {})[v["name"]] = _gluster_split_brain(out)
                for p in server["peers"]:
                    names.add(p["hostname"])
                    names.update(p["other_names"])
        elif _find_tool("gluster"):
            result["errors"]["gluster"] = "the gluster command needs a superuser connection"
        server["resolved"] = {n: _resolve(n) for n in sorted(names)}
        result["server"] = server
    return result


def _brick_xattrs(path):
    """trusted.gfid and trusted.afr.* of an entry on a brick (root only):
    the afr ones are a brick's pending data/metadata/entry changes it holds
    against another brick of the replica."""
    out = {}
    if not hasattr(os, "listxattr"):
        return out
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError:
        return out
    for n in names:
        if n == "trusted.gfid" or n.startswith("trusted.afr."):
            try:
                v = os.getxattr(path, n, follow_symlinks=False)
            except OSError:
                continue
            if n == "trusted.gfid" and len(v) == 16:
                h = v.hex()
                out["gfid"] = "%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])
            elif n.startswith("trusted.afr.") and len(v) == 12:
                counts = struct.unpack(">III", v)
                if n != "trusted.afr.dirty":
                    out.setdefault("afr", {})[n[len("trusted.afr."):]] = list(counts)
                elif any(counts):
                    out["dirty"] = list(counts)
    return out


def _walk_brick_entry(path, timeout=60.0, limit=2000000, skip_top=()):
    """Files, directories, bytes and the newest modification under `path`
    on a brick, without following links."""
    import time
    st = os.lstat(path)
    info = {"type": "directory" if stat_mod.S_ISDIR(st.st_mode) else "file" if stat_mod.S_ISREG(st.st_mode)
            else "symlink" if stat_mod.S_ISLNK(st.st_mode) else "other",
            "mtime": int(st.st_mtime), "uid": st.st_uid, "gid": st.st_gid, "mode": "%o" % stat_mod.S_IMODE(st.st_mode),
            "files": 0, "dirs": 0, "bytes": 0, "newest": int(st.st_mtime), "newest_path": "", "unreadable": 0}
    info.update(_brick_xattrs(path))
    if info["type"] != "directory":
        info["files"], info["bytes"] = 1, st.st_size
        return info
    deadline = time.time() + timeout
    seen = 0

    def onerror(e):
        info["unreadable"] += 1

    for root, dirs, files in os.walk(path, onerror=onerror):
        if root == path and skip_top:
            dirs[:] = [d for d in dirs if d not in skip_top]
        for name in dirs + files:
            seen += 1
            if seen > limit or time.time() > deadline:
                info["incomplete"] = "stopped after %d entries (%s)" % (
                    seen - 1, "limit" if seen > limit else "%d s" % timeout)
                return info
            full = os.path.join(root, name)
            try:
                s = os.lstat(full)
            except OSError:
                info["unreadable"] += 1
                continue
            if stat_mod.S_ISDIR(s.st_mode):
                info["dirs"] += 1
            else:
                info["files"] += 1
                info["bytes"] += s.st_size
            if s.st_mtime > info["newest"]:
                info["newest"], info["newest_path"] = int(s.st_mtime), os.path.relpath(full, path)
    return info


def op_gluster_inspect(req):
    """One entry (a path inside a volume) as each of this host's bricks of
    that volume holds it, to compare the bricks' versions."""
    volume = str(req.get("volume") or "")
    rel = str(req.get("path") or "").strip("/")
    norm = os.path.normpath(rel) if rel else ""
    if not volume or norm.startswith("..") or os.path.isabs(norm) or norm.split(os.sep)[0] == ".glusterfs":
        raise ValueError("a path inside the volume, please")
    bricks = {}
    for p in _gluster_processes():
        if p["kind"] == "brick" and p["volume"] == volume:
            bricks[p["path"]] = {"host": p["host"], "running": True}
    own = set(_own_addresses())
    for v in _gluster_layout():
        if v["name"] != volume:
            continue
        for b in v["bricks"]:
            if b["path"] not in bricks and own.intersection(_resolve(b["host"])):
                bricks[b["path"]] = {"host": b["host"], "running": False}
    out = []
    for path, b in sorted(bricks.items()):
        entry = {"host": b["host"], "brick": path, "running": b["running"]}
        target = os.path.join(path, norm) if norm else path
        if not os.path.lexists(target):
            entry["exists"] = False
            if not os.access(path, os.X_OK):
                entry["error"] = "can't look inside the brick (permission denied)"
        else:
            entry["exists"] = True
            try:
                # The brick's root also holds .glusterfs: a hard link of every file.
                entry.update(_walk_brick_entry(target, timeout=float(req.get("timeout") or 60),
                                               skip_top=() if norm else (".glusterfs",)))
            except OSError as e:
                entry["error"] = e.strerror or str(e)
        out.append(entry)
    return {"volume": volume, "path": "/" + norm if norm else "/", "bricks": out, "root": os.geteuid() == 0}


# ---------------------------------------------------------------- copying a brick's copy into a mount

# Streams for copying an entry out of a brick and into a mount: magshell
# relays the bytes between two agents (`stream_read` here, `stream_write`
# there), in order, one request at a time per stream.
_copy_streams = {}
_copy_lock = threading.Lock()


def _local_brick(volume):
    """This host's bricks of `volume` (paths), running or not."""
    bricks = {p["path"] for p in _gluster_processes() if p["kind"] == "brick" and p["volume"] == volume}
    own = set(_own_addresses())
    for v in _gluster_layout():
        if v["name"] == volume:
            for b in v["bricks"]:
                if own.intersection(_resolve(b["host"])):
                    bricks.add(b["path"])
    return bricks


def _relative(path):
    rel = os.path.normpath(str(path or "").strip("/")) if str(path or "").strip("/") else ""
    if not rel or rel == "." or rel.startswith("..") or os.path.isabs(rel) or rel.split(os.sep)[0] == ".glusterfs":
        raise ValueError("a path inside the volume, please (not its root)")
    return rel


def _new_stream(kind, **fields):
    import uuid
    sid = uuid.uuid4().hex
    # Its lock: one read or write at a time, and none while it is being closed.
    s = dict(kind=kind, done=0, lock=threading.Lock(), closed=False, **fields)
    with _copy_lock:
        _copy_streams[sid] = s
    return sid, s


def _get_stream(req):
    with _copy_lock:
        s = _copy_streams.get(req.get("stream"))
    if s is None:
        raise KeyError("no such copy stream")
    return s


def _finish_process(proc, what):
    """Waits for tar; its complaints, if it failed."""
    err = proc.stderr.read().decode("utf-8", "replace") if proc.stderr else ""
    rc = proc.wait()
    with _children_lock:
        _children.discard(proc)
    lines = [l for l in err.splitlines() if l.strip()]
    # GNU tar: 1 is "some files differ / changed as we read them".
    if rc not in (0, 1) or (rc == 1 and not lines):
        return "%s failed (exit status %d)%s" % (what, rc, ": " + "; ".join(lines[-3:]) if lines else "")
    return None, lines


def op_brick_read_open(req):
    """Starts reading an entry straight from this host's brick of a volume:
    a directory as a tar stream of its contents, a file as its bytes."""
    volume = str(req.get("volume") or "")
    rel = _relative(req.get("path"))
    bricks = _local_brick(volume)
    brick = str(req.get("brick") or "")
    if brick not in bricks:
        raise ValueError("%s isn't a brick of %s on this host" % (brick or "(none)", volume))
    path = os.path.join(brick, rel)
    st = os.lstat(path)
    if stat_mod.S_ISDIR(st.st_mode):
        tar = _find_tool("tar")
        if not tar:
            raise ValueError("tar isn't installed")
        # Without --xattrs: gluster's trusted.* attributes must stay on the brick.
        proc = subprocess.Popen([tar, "-c", "-f", "-", "--numeric-owner", "-C", path, "."],
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        with _children_lock:
            _children.add(proc)
        sid, _ = _new_stream("read", proc=proc, fd=proc.stdout.fileno())
        return {"stream": sid, "type": "directory"}
    if stat_mod.S_ISREG(st.st_mode):
        fd = os.open(path, os.O_RDONLY)
        sid, _ = _new_stream("read", proc=None, fd=fd)
        return {"stream": sid, "type": "file", "size": st.st_size, "mode": "%o" % stat_mod.S_IMODE(st.st_mode)}
    raise ValueError("only directories and regular files can be copied")


def op_stream_read(req):
    """Up to `size` bytes of a read stream; eof (and how it ended) at the end."""
    s = _get_stream(req)
    with s["lock"]:
        if s["closed"]:
            raise KeyError("the copy stream was stopped")
        return _stream_read(req, s)


def _stream_read(req, s):
    size = max(1, min(int(req.get("size") or 524288), 4 << 20))
    chunks, got = [], 0
    while got < size:
        data = os.read(s["fd"], size - got)
        if not data:
            break
        chunks.append(data)
        got += len(data)
        if s["proc"] is not None and got:
            break  # a pipe: send what there is
    data = b"".join(chunks)
    s["done"] += len(data)
    out = {"data": base64.b64encode(data).decode("ascii"), "done": s["done"], "eof": not data}
    if not data:
        out.update(_close_stream(req.get("stream"), "reading the brick"))
    return out


def _close_stream(sid, what):
    """Ends a stream normally; the caller holds its lock."""
    with _copy_lock:
        s = _copy_streams.pop(sid, None)
    if s is None:
        return {}
    s["closed"] = True
    result = {}
    if s["proc"] is not None:
        if s["kind"] == "write":
            try:
                s["proc"].stdin.close()
            except OSError:
                pass
        else:
            try:
                s["proc"].stdout.close()
            except OSError:
                pass
        r = _finish_process(s["proc"], what)
        if isinstance(r, str):
            result["error"] = r
        elif r[1]:
            result["warnings"] = r[1][-5:]
    else:
        try:
            if s["kind"] == "write":
                os.fsync(s["fd"])
            os.close(s["fd"])
        except OSError as e:
            result["error"] = "%s: %s" % (what, e.strerror or e)
    return result


def op_mount_write_open(req):
    """Starts writing a new entry inside a mounted GlusterFS filesystem: a
    directory from a tar stream, or a file. Never over an existing name."""
    target = str(req.get("mount") or "")
    if target not in {m["target"] for m in _mounts() if m["fstype"] in ("fuse.glusterfs", "glusterfs")}:
        raise ValueError("%s isn't a GlusterFS mount on this host" % (target or "(none)"))
    rel = _relative(req.get("name"))
    dest = os.path.join(target, rel)
    if os.path.lexists(dest):
        raise ValueError("%s already exists" % dest)
    if not os.path.isdir(os.path.dirname(dest)):
        raise ValueError("%s doesn't exist" % os.path.dirname(dest))
    if req.get("type") == "directory":
        tar = _find_tool("tar")
        if not tar:
            raise ValueError("tar isn't installed")
        os.mkdir(dest, 0o755)
        cmd = [tar, "-x", "-f", "-", "--numeric-owner", "-p", "-C", dest]
        if os.geteuid() != 0:
            cmd.insert(5, "--no-same-owner")
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                start_new_session=True)
        with _children_lock:
            _children.add(proc)
        sid, _ = _new_stream("write", proc=proc, fd=proc.stdin.fileno(), dest=dest)
    else:
        mode = int(str(req.get("mode") or "644"), 8) & 0o7777
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        sid, _ = _new_stream("write", proc=None, fd=fd, dest=dest)
    return {"stream": sid, "path": dest}


def op_stream_write(req):
    s = _get_stream(req)
    data = base64.b64decode(req.get("data") or "")
    with s["lock"]:
        if s["closed"]:
            raise KeyError("the copy stream was stopped")
        return _stream_write(req, s, data)


def _stream_write(req, s, data):
    view = memoryview(data)
    while view:
        try:
            n = os.write(s["fd"], view)
        except OSError as e:
            if s["proc"] is not None:
                r = _close_stream(req.get("stream"), "unpacking into the mount")
                raise ValueError(r.get("error") or ("writing: %s" % (e.strerror or e)))
            raise
        view = view[n:]
    s["done"] += len(data)
    return {"done": s["done"]}


def op_stream_close(req):
    """Ends a stream: for a write, waits for tar to finish unpacking."""
    with _copy_lock:
        s = _copy_streams.get(req.get("stream"))
    if s is None:
        raise KeyError("no such copy stream")
    with s["lock"]:
        r = _close_stream(req.get("stream"), "unpacking into the mount" if req.get("write") else "reading the brick")
    if r.get("error"):
        raise ValueError(r["error"])
    return r


def op_stream_abort(req):
    """Stops a stream (Cancel): kills its tar. What was written stays, to be looked at or removed."""
    with _copy_lock:
        s = _copy_streams.pop(req.get("stream"), None)
    if s is None:
        return {"aborted": False}
    # Kill tar first: a read or write blocked on it then returns, and its lock is free.
    if s["proc"] is not None:
        _kill_group(s["proc"])
    with s["lock"]:
        s["closed"] = True
        if s["proc"] is not None:
            try:
                s["proc"].wait()
            except Exception:
                pass
            for f in (s["proc"].stdin, s["proc"].stdout, s["proc"].stderr):
                try:
                    if f:
                        f.close()
                except OSError:
                    pass
            with _children_lock:
                _children.discard(s["proc"])
        else:
            try:
                os.close(s["fd"])
            except OSError:
                pass
    return {"aborted": True, "path": s.get("dest", "")}

OPS = {
    "ping": op_ping,
    "authorized_keys": op_authorized_keys,
    "authorized_keys_comment": op_authorized_keys_comment,
    "authorized_keys_append": op_authorized_keys_append,
    "authorized_keys_all": op_authorized_keys_all,
    "accounts_audit": op_accounts_audit,
    "storage": op_storage,
    "containers": op_containers,
    "network": op_network,
    "glusterfs": op_glusterfs,
    "gluster_inspect": op_gluster_inspect,
    "brick_read_open": op_brick_read_open,
    "stream_read": op_stream_read,
    "mount_write_open": op_mount_write_open,
    "stream_write": op_stream_write,
    "stream_close": op_stream_close,
    "stream_abort": op_stream_abort,
    "info": op_info,
    "ssh_kexinit": op_ssh_kexinit,
    "exec": op_exec,
    "pty_open": op_pty_open,
    "pty_input": op_pty_input,
    "pty_resize": op_pty_resize,
    "pty_signal": op_pty_signal,
    "pty_close": op_pty_close,
}

# Handled on the main loop, in arrival order: keystrokes must not be reordered,
# and a session must exist before input for it arrives. All of these are quick.
INLINE_OPS = {"pty_open", "pty_input", "pty_resize", "pty_signal", "pty_close"}


def handle(req):
    # Requests without an id (e.g. keystrokes) get no reply; errors go to stderr.
    rid = req.get("id")
    try:
        op = OPS.get(req.get("op"))
        if op is None:
            raise ValueError("unknown op %r" % (req.get("op"),))
        result = op(req)
        if rid is not None:
            send({"type": "reply", "id": rid, "ok": True, "result": result})
    except Exception as e:
        error = "%s: %s" % (type(e).__name__, e)
        if rid is not None:
            send({"type": "reply", "id": rid, "ok": False, "error": error})
        else:
            sys.stderr.write("magshell agent: %s failed: %s\n" % (req.get("op"), error))
            sys.stderr.flush()


def main():
    send({"type": "hello", "protocol": PROTOCOL_VERSION, "info": system_info()})
    for line in iter(_in.readline, b""):
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line.decode("utf-8"))
        except ValueError as e:
            send({"type": "error", "error": "bad request: %s" % e})
            continue
        if req.get("op") in INLINE_OPS:
            handle(req)
        else:
            t = threading.Thread(target=handle, args=(req,))
            t.daemon = True
            t.start()

    # stdin closed: the client went away. Take any running commands with us.
    with _children_lock:
        for proc in list(_children):
            _kill_group(proc)
    with _sessions_lock:
        sessions = list(_sessions.values())
    for s in sessions:
        try:
            os.killpg(s.pid, signal.SIGHUP)
        except OSError:
            pass
    os._exit(0)


main()
