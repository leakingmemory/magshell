# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's authorized_keys_all operation with a fake password
# database and a fake root, so it runs unprivileged.
#   python3 agent_keys_test.py path/to/agent.py [work-dir]
import collections
import os
import shutil
import sys
import tempfile
import types

failures = 0


def check(cond, what):
    global failures
    if not cond:
        failures += 1
        print("FAILED:", what)


source = open(sys.argv[1]).read()
assert "\nmain()\n" in source
agent = {"__name__": "magshell_agent"}
exec(compile(source.replace("\nmain()\n", "\n"), sys.argv[1], "exec"), agent)

base = tempfile.mkdtemp(prefix="magshell-agent-keys-", dir=sys.argv[2] if len(sys.argv) > 2 else None)
try:
    Pw = collections.namedtuple("Pw", "pw_name pw_passwd pw_uid pw_gid pw_gecos pw_dir pw_shell")
    users = [
        Pw("root", "x", 0, 0, "", os.path.join(base, "root"), "/bin/sh"),
        Pw("alice", "x", 1000, 1000, "", os.path.join(base, "alice"), "/bin/bash"),
        Pw("bob", "x", 1001, 1001, "", os.path.join(base, "bob"), "/bin/bash"),
        Pw("git", "x", 999, 999, "", os.path.join(base, "git"), "/usr/sbin/nologin"),
        Pw("alice", "x", 1000, 1000, "", os.path.join(base, "alice"), "/bin/bash"),  # listed twice
    ]
    fake_pwd = types.ModuleType("pwd")
    fake_pwd.getpwall = lambda: list(users)
    fake_pwd.getpwnam = lambda n: next(u for u in users if u.pw_name == n)
    fake_pwd.getpwuid = lambda uid: next(u for u in users if u.pw_uid == uid)
    sys.modules["pwd"] = fake_pwd

    def put(path, text):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    ed = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
    put(os.path.join(base, "alice/.ssh/authorized_keys"), ed + " alice@laptop\n")
    put(os.path.join(base, "alice/.ssh/authorized_keys2"), ed + " old\n")
    put(os.path.join(base, "git/.ssh/authorized_keys"), 'command="gitolite" ' + ed + " deploy\n")
    put(os.path.join(base, "central/bob"), ed + " central\n")  # AuthorizedKeysFile <dir>/%u
    os.makedirs(os.path.join(base, "bob"))

    # Not root: refused
    real_geteuid = os.geteuid
    os.geteuid = lambda: 1000
    try:
        agent["op_authorized_keys_all"]({})
        check(False, "non-root is refused")
    except ValueError as e:
        check("superuser" in str(e), "non-root error mentions superuser")

    # As (fake) root, with the default AuthorizedKeysFile
    os.geteuid = lambda: 0
    agent["_sshd_keys_settings"] = lambda: ([".ssh/authorized_keys", ".ssh/authorized_keys2"], "test", "")
    res = agent["op_authorized_keys_all"]({})
    got = [(a["user"], os.path.basename(a["path"]), a.get("exists")) for a in res["accounts"]]
    # root first and always (its file is missing), then by name; bob has none; alice once
    check(got == [("root", "authorized_keys", False), ("alice", "authorized_keys", True),
                  ("alice", "authorized_keys2", True), ("git", "authorized_keys", True)], "accounts: %r" % got)
    check(res["users_checked"] == 4, "users checked: %r" % res["users_checked"])
    git = res["accounts"][3]
    check(git["shell"] == "/usr/sbin/nologin" and "gitolite" in git["content"], "git account content")
    check(all(len(a.get("sha256", "")) == 64 for a in res["accounts"]), "every file has a sha256")

    # Patterns: %u and absolute paths, %% and %U
    p = fake_pwd.getpwnam("bob")
    check(agent["_expand_keys_pattern"](os.path.join(base, "central/%u"), p) == os.path.join(base, "central/bob"),
          "%u in an absolute pattern")
    check(agent["_expand_keys_pattern"]("keys/%U-100%%", p) == os.path.join(p.pw_dir, "keys/1001-100%"),
          "%U and %% in a relative pattern")
    agent["_sshd_keys_settings"] = lambda: ([os.path.join(base, "central/%u")], "test", "/usr/bin/keyserver %u")
    res = agent["op_authorized_keys_all"]({})
    got = [(a["user"], a.get("exists")) for a in res["accounts"]]
    check(got == [("root", False), ("bob", True)], "central key files: %r" % got)
    check(res["keys_command"] == "/usr/bin/keyserver %u", "AuthorizedKeysCommand is reported")

    # An unreadable file is reported on its account, not fatal
    agent["_sshd_keys_settings"] = lambda: ([".ssh/authorized_keys"], "test", "")
    os.makedirs(os.path.join(base, "bob/.ssh/authorized_keys"))  # a directory where the file should be
    res = agent["op_authorized_keys_all"]({})
    bob = [a for a in res["accounts"] if a["user"] == "bob"]
    check(len(bob) == 1 and "error" in bob[0], "unreadable file reported: %r" % bob)
    os.geteuid = real_geteuid
finally:
    shutil.rmtree(base)

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
