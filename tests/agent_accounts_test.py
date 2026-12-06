# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's accounts_audit operation with fake account databases and
# a fake root, so it runs unprivileged.
#   python3 agent_accounts_test.py path/to/agent.py [work-dir]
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
state = agent["_password_state"]

# Password fields: the state and scheme only, never the hash
check(state("") == ("empty", "", ""), "empty")
check(state("$y$j9T$abc$def") == ("set", "yescrypt", ""), "yescrypt")
check(state("$6$salt$hash") == ("set", "sha512", ""), "sha512")
check(state("$1$salt$hash") == ("set", "md5", ""), "md5")
check(state("abcdefghijklm") == ("set", "des", ""), "des")
check(state("!$6$salt$hash") == ("locked", "sha512", "!"), "linux lock")
check(state("*LOCKED*$6$salt$hash") == ("locked", "sha512", "*LOCKED*"), "freebsd lock")
check(state("!!") == ("locked", "", "!"), "never set (RHEL)")
check(state("*") == ("disabled", "", ""), "disabled")
check(state("!") == ("locked", "", "!"), "locked without password")
check(state(None) == ("unknown", "", ""), "no shadow entry")

base = tempfile.mkdtemp(prefix="magshell-agent-accounts-", dir=sys.argv[2] if len(sys.argv) > 2 else None)
try:
    Pw = collections.namedtuple("Pw", "pw_name pw_passwd pw_uid pw_gid pw_gecos pw_dir pw_shell")
    Gr = collections.namedtuple("Gr", "gr_name gr_passwd gr_gid gr_mem")
    users = [
        Pw("root", "x", 0, 0, "Charlie &", os.path.join(base, "root"), "/bin/sh"),
        Pw("alice", "x", 1000, 1000, "Alice", os.path.join(base, "alice"), "/bin/bash"),
        Pw("git", "x", 999, 999, "", os.path.join(base, "git"), "/usr/sbin/nologin"),
        Pw("toor", "x", 0, 0, "", os.path.join(base, "toor"), "/bin/sh"),
    ]
    groups = [Gr("wheel", "x", 10, ["alice"]), Gr("alice", "x", 1000, []), Gr("root", "x", 0, [])]
    fake_pwd = types.ModuleType("pwd")
    fake_pwd.getpwall = lambda: list(users)
    fake_pwd.getpwnam = lambda n: next(u for u in users if u.pw_name == n)
    fake_pwd.getpwuid = lambda uid: next(u for u in users if u.pw_uid == uid)
    fake_grp = types.ModuleType("grp")
    fake_grp.getgrall = lambda: list(groups)
    sys.modules["pwd"] = fake_pwd
    sys.modules["grp"] = fake_grp

    os.makedirs(os.path.join(base, "git/.ssh"))
    with open(os.path.join(base, "git/.ssh/authorized_keys"), "w") as f:
        f.write("# deploy keys\nssh-ed25519 AAAA one\n\nssh-ed25519 BBBB two\n")
    agent["_shadow_entries"] = lambda: {
        "root": {"password": "$6$s$h", "changed": 86400 * 20000, "max_days": None, "password_expires": None,
                 "expires": None},
        "alice": {"password": "", "changed": None, "max_days": None, "password_expires": None, "expires": None},
        "git": {"password": "!", "changed": None, "max_days": None, "password_expires": None, "expires": None},
        "toor": {"password": "$1$s$h", "changed": None, "max_days": None, "password_expires": None,
                 "expires": 86400},
    }
    agent["_login_shells"] = lambda: {"/bin/sh", "/bin/bash"}
    agent["_sshd_keys_settings"] = lambda: ([".ssh/authorized_keys"], "test", "")
    agent["_sshd_config"] = lambda: ({"passwordauthentication": ["no"], "permitrootlogin": ["prohibit-password"],
                                      "allowgroups": ["wheel git"], "port": ["22"]}, "test")

    real_geteuid = os.geteuid
    os.geteuid = lambda: 1000
    try:
        agent["op_accounts_audit"]({})
        check(False, "non-root is refused")
    except ValueError as e:
        check("superuser" in str(e), "non-root error")

    os.geteuid = lambda: 0
    res = agent["op_accounts_audit"]({})
    by = {a["user"]: a for a in res["accounts"]}
    check(set(by) == {"root", "alice", "git", "toor"}, "accounts: %r" % sorted(by))
    check(by["root"]["password"] == "set" and by["root"]["scheme"] == "sha512", "root password")
    check(by["root"]["changed"] == 86400 * 20000, "root changed")
    check(by["alice"]["password"] == "empty" and by["alice"]["shell_ok"], "alice: empty password, login shell")
    check("wheel" in by["alice"]["groups"] and "alice" in by["alice"]["groups"], "alice groups %r" % by["alice"]["groups"])
    check(by["git"]["password"] == "locked" and not by["git"]["shell_ok"] and by["git"]["keys"] == 2, "git")
    check(by["toor"]["scheme"] == "md5" and by["toor"]["expires"] == 86400 and by["toor"]["uid"] == 0, "toor")
    check(res["sshd"] == {"passwordauthentication": ["no"], "permitrootlogin": ["prohibit-password"],
                          "allowgroups": ["wheel git"]}, "sshd subset %r" % res["sshd"])
    check("hash" not in repr(res) and "$6$" not in repr(res) and "$1$" not in repr(res), "no hashes passed on")
    # An empty shell field means /bin/sh (FreeBSD's toor has one).
    users.append(Pw("toor2", "x", 0, 0, "", os.path.join(base, "toor2"), ""))
    by = {a["user"]: a for a in agent["op_accounts_audit"]({})["accounts"]}
    check(by["toor2"]["shell"] == "/bin/sh" and by["toor2"]["shell_ok"], "empty shell %r" % by["toor2"])
    # Without /etc/shells, only recognisable shells count.
    agent["_login_shells"] = lambda: None
    users.append(Pw("sync", "x", 5, 0, "", "/sbin", "/bin/sync"))
    by = {a["user"]: a for a in agent["op_accounts_audit"]({})["accounts"]}
    check(by["root"]["shell_ok"] and by["alice"]["shell_ok"] and not by["sync"]["shell_ok"]
          and not by["git"]["shell_ok"], "fallback without /etc/shells")
    os.geteuid = real_geteuid
finally:
    shutil.rmtree(base)

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
