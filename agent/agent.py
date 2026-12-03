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

import json
import os
import platform
import signal
import socket
import subprocess
import threading

PROTOCOL_VERSION = 1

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


OPS = {"ping": op_ping, "info": op_info, "exec": op_exec}


def handle(req):
    rid = req.get("id")
    try:
        op = OPS.get(req.get("op"))
        if op is None:
            raise ValueError("unknown op %r" % (req.get("op"),))
        send({"type": "reply", "id": rid, "ok": True, "result": op(req)})
    except Exception as e:
        send({"type": "reply", "id": rid, "ok": False, "error": "%s: %s" % (type(e).__name__, e)})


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
        t = threading.Thread(target=handle, args=(req,))
        t.daemon = True
        t.start()

    # stdin closed: the client went away. Take any running commands with us.
    with _children_lock:
        for proc in list(_children):
            _kill_group(proc)
    os._exit(0)


main()
