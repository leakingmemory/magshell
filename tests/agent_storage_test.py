# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's storage parsing: mount escapes, zpool status, and the
# storage op with faked tools.
#   python3 agent_storage_test.py path/to/agent.py
import sys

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

u = agent["_unescape_mount"]
check(u(r"/mnt/my\040disk") == "/mnt/my disk", "space")
check(u(r"/a\134b") == "/a\\b", "backslash")
check(u(r"/a\04") == r"/a\04", "short escape left alone")

STATUS = """  pool: tank
 state: DEGRADED
status: One or more devices could not be opened.  Sufficient replicas exist for
\tthe pool to continue functioning in a degraded state.
action: Attach the missing device and online it using 'zpool online'.
   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-2Q
  scan: scrub repaired 0B in 00:10:12 with 0 errors on Sun Nov  1 00:34:13 2026
config:

\tNAME                             STATE     READ WRITE CKSUM
\ttank                             DEGRADED     0     0     0
\t  mirror-0                       DEGRADED     0     0     0
\t    /dev/disk/by-id/ata-A-part1  ONLINE       0     0     3
\t    /dev/sdc1                    UNAVAIL      0     0     0  cannot open
\tlogs
\t  /dev/nvme0n1p4                 ONLINE       0     0     0
\tspares
\t  /dev/sdd1                      AVAIL

errors: No known data errors

  pool: zroot
 state: ONLINE
config:

\tNAME          STATE     READ WRITE CKSUM
\tzroot         ONLINE       0     0     0
\t  /dev/gpt/zfs0  ONLINE       0     0     0

errors: No known data errors
"""
pools = agent["_zpool_status"](STATUS)
check([p["name"] for p in pools] == ["tank", "zroot"], "pools %r" % [p["name"] for p in pools])
tank = pools[0]
check(tank["state"] == "DEGRADED" and tank["status"].startswith("One or more devices"), "tank state/status")
check(tank["scan"].startswith("scrub repaired 0B"), "scan")
check(tank["errors"] == "No known data errors", "errors")
check([c["name"] for c in tank["config"]] == ["tank", "logs", "spares"], "config %r" % [c["name"] for c in tank["config"]])
mirror = tank["config"][0]["children"][0]
check(mirror["name"] == "mirror-0" and mirror["state"] == "DEGRADED", "mirror")
a, c = mirror["children"]
check(a["name"] == "disk/by-id/ata-A-part1" and a["cksum"] == "3", "device a %r" % a)
check(c["name"] == "sdc1" and c["state"] == "UNAVAIL" and c["note"] == "cannot open", "device c %r" % c)
check(tank["config"][1]["state"] == "" and tank["config"][1]["children"][0]["name"] == "nvme0n1p4", "logs")
check(tank["config"][2]["children"][0]["state"] == "AVAIL", "spare")
check(pools[1]["config"][0]["children"][0]["name"] == "gpt/zfs0", "zroot device")

# The op, with faked tools and mounts.
agent["platform"].system = lambda: "FreeBSD"
agent["_mounts"] = lambda: [
    {"source": "zroot/ROOT/default", "target": "/", "fstype": "zfs", "options": "rw", "root": "/", "dev": ""},
    {"source": "devfs", "target": "/dev", "fstype": "devfs", "options": "rw", "root": "/", "dev": ""},
    {"source": "/dev/ada1p1", "target": "/data", "fstype": "ufs", "options": "rw", "root": "/", "dev": ""},
]
agent["_statvfs_all"] = lambda targets, timeout=5.0: {
    t: ({"size": 100, "used": 40, "avail": 60, "files": 10, "files_free": 5} if t != "/data" else None)
    for t in targets}
outputs = {
    ("sysctl",): "0 DISK ada0 240057409536 512 hd 16 sc 63\n1 PART ada0p1 524288 512 i 1 o 20480 ty freebsd-boot xs GPT xt 83bd6b9d\n1 PART ada0p2 238000000000 512 i 2 o 544768 ty freebsd-zfs xs GPT xt 516e7cba\n2 LABEL gpt/zfs0 238000000000 512 i 0 o 0\n",
    ("zpool", "list"): "zroot\t238000000000\t40000000000\t198000000000\t12\t16\tONLINE\n",
    ("zpool", "status"): STATUS.split("\n\n  pool: zroot")[0].replace("tank", "x") + "\n  pool: zroot\n state: ONLINE\nconfig:\n\n\tNAME  STATE  READ WRITE CKSUM\n\tzroot ONLINE 0 0 0\n\t  /dev/gpt/zfs0 ONLINE 0 0 0\n\nerrors: No known data errors\n",
    ("zfs", "list"): "zroot\tfilesystem\t40000000000\t190000000000\t96K\tnone\tnone\tnone\t-\tnone\tno\t1.50\nzroot/ROOT/default\tfilesystem\t30000000000\t190000000000\t30000000000\t0\t0\t0\t-\t/\tyes\t1.62\n",
}
agent["_find_tool"] = lambda name: "/sbin/" + name if name in ("sysctl", "zpool", "zfs") else None


def fake(argv, timeout=20):
    for key, out in outputs.items():
        if tuple(argv[:len(key)]) == key:
            return out, None
    return None, "unexpected %r" % argv


agent["_tool_output"] = fake
r = agent["op_storage"]({})
check(r["system"] == "FreeBSD" and r["errors"] == {}, "errors %r" % r["errors"])
check([m["target"] for m in r["mounts"]] == ["/", "/data"], "pseudo filesystems left out")
check(r["mounts"][0]["used"] == 40 and r["mounts"][1]["error"] == "not responding", "usage and hung mount")
check(r["mounts"][1]["kname"] == "ada1p1", "kname %r" % r["mounts"][1].get("kname"))
check([g["name"] for g in r["geom"]] == ["ada0", "ada0p1", "ada0p2", "gpt/zfs0"], "geom")
check(r["geom"][2]["type"] == "freebsd-zfs" and r["geom"][0]["scheme"] == "", "geom attrs")
check(r["zpools"][0]["name"] == "zroot" and r["zpools"][0]["status"]["state"] == "ONLINE", "zpool")
check(r["datasets"][1]["mountpoint"] == "/" and r["datasets"][1]["compressratio"] == "1.62", "datasets")
check("vgs" not in r, "no LVM without vgs")

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
