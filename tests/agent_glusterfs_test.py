# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's glusterfs parsing: the gluster CLI's text output (built
# without XML), glusterd's directory layout, mount sources, and the op.
#   python3 agent_glusterfs_test.py path/to/agent.py [work-dir]
import os
import shutil
import sys
import tempfile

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

check(agent["_gluster_source"]("Storage3.esxi2:/gv0") == (["Storage3.esxi2"], "gv0"), "source")
check(agent["_gluster_source"]("s1,s2:/gv1") == (["s1", "s2"], "gv1"), "source with several servers")

INFO = """
Volume Name: gv0
Type: Replicate
Volume ID: 5c7e2a7e-1d1b-4c8e-9a51-3f1a9f0c2b11
Status: Started
Snapshot Count: 0
Number of Bricks: 1 x 3 = 3
Transport-type: tcp
Bricks:
Brick1: Storage.esxi2:/data/brick1/gv0
Brick2: Storage2.esxi2:/data/brick1/gv0
Brick3: Storage3.esxi2:/data/brick1/gv0 (arbiter)
Options Reconfigured:
cluster.granular-entry-heal: on
storage.fips-mode-rchecksum: on
transport.address-family: inet
nfs.disable: on
performance.client-io-threads: off

Volume Name: scratch
Type: Distribute
Volume ID: 11111111-2222-3333-4444-555555555555
Status: Stopped
Snapshot Count: 0
Number of Bricks: 1
Transport-type: tcp
Bricks:
Brick1: Storage.esxi2:/data/scratch
"""
vols = agent["_gluster_volume_info"](INFO)
check([v["name"] for v in vols] == ["gv0", "scratch"], "volumes")
gv0 = vols[0]
check(gv0["type"] == "Replicate" and gv0["status"] == "Started" and gv0["layout"] == "1 x 3 = 3", "gv0 %r" % gv0)
check(gv0["bricks"][2] == {"host": "Storage3.esxi2", "path": "/data/brick1/gv0", "arbiter": True}, "arbiter")
check(gv0["options"]["transport.address-family"] == "inet" and len(gv0["options"]) == 5, "options")
check(vols[1]["status"] == "Stopped" and vols[1]["bricks"][0]["path"] == "/data/scratch", "scratch")

PEERS = """Number of Peers: 2

Hostname: Storage2.esxi2
Uuid: 42b8a880-815c-4ef0-9eb2-8fe459833678
State: Peer in Cluster (Connected)
Other names:
10.55.1.105

Hostname: Storage3.esxi2
Uuid: 6ef2165b-b367-462b-8782-da4b9c49b11d
State: Peer in Cluster (Disconnected)
"""
peers = agent["_gluster_peer_status"](PEERS)
check(len(peers) == 2 and peers[0]["state"] == "Peer in Cluster (Connected)", "peers")
check(peers[0]["other_names"] == ["10.55.1.105"] and peers[1]["other_names"] == [], "other names")
check(peers[1]["uuid"].startswith("6ef2165b"), "uuid")

STATUS = """Status of volume: gv0
Gluster process                             TCP Port  RDMA Port  Online  Pid
------------------------------------------------------------------------------
Brick Storage.esxi2:/data/brick1/gv0        53473     0          Y       1100
Brick Storage2.esxi2:/data/brick1/gv0       N/A       N/A        N       N/A
Brick Storage3.esxi2:/a/very/long/path/to/t
he/brick1/gv0                               49152     0          Y       2201
Self-heal Daemon on localhost               N/A       N/A        Y       1200
Self-heal Daemon on Storage3.esxi2          N/A       N/A        Y       2210

Task Status of Volume gv0
------------------------------------------------------------------------------
There are no active volume tasks

"""
st = agent["_gluster_volume_status"](STATUS)
check(len(st) == 1 and st[0]["name"] == "gv0", "status volumes")
procs = st[0]["processes"]
check(len(procs) == 5, "processes %r" % [p["name"] for p in procs])
check(procs[0]["kind"] == "brick" and procs[0]["online"] and procs[0]["port"] == "53473", "online brick")
check(procs[1]["host"] == "Storage2.esxi2" and not procs[1]["online"], "offline brick")
check(procs[2]["path"] == "/a/very/long/path/to/the/brick1/gv0" and procs[2]["pid"] == "2201",
      "wrapped brick %r" % procs[2])
check(procs[3]["kind"] == "daemon" and procs[3]["name"] == "Self-heal Daemon on localhost", "daemon")

HEAL = """Brick Storage.esxi2:/data/brick1/gv0
Status: Connected
Total Number of entries: 0
Number of entries in heal pending: 0
Number of entries in split-brain: 0
Number of entries possibly healing: 0

Brick Storage2.esxi2:/data/brick1/gv0
Status: Transport endpoint is not connected
Total Number of entries: -
Number of entries in heal pending: -
Number of entries in split-brain: -
Number of entries possibly healing: -

Brick Storage3.esxi2:/data/brick1/gv0
Status: Connected
Total Number of entries: 12
Number of entries in heal pending: 11
Number of entries in split-brain: 1
Number of entries possibly healing: 0
"""
heal = agent["_gluster_heal"](HEAL)
check(len(heal) == 3 and heal[0]["pending"] == 0 and heal[0]["status"] == "Connected", "heal ok")
check(heal[1]["status"] == "Transport endpoint is not connected" and heal[1]["pending"] == "-", "heal down")
check(heal[2]["pending"] == 11 and heal[2]["split_brain"] == 1, "heal pending")

base = tempfile.mkdtemp(prefix="magshell-gluster-", dir=sys.argv[2] if len(sys.argv) > 2 else None)
try:
    for d in ("gv0/bricks", "empty"):
        os.makedirs(os.path.join(base, d))
    for b in ("Storage.esxi2:-data-brick1-gv0", "Storage2.esxi2:-data-brick1-gv0"):
        open(os.path.join(base, "gv0/bricks", b), "w").close()
    layout = agent["_gluster_layout"](base)
    check([v["name"] for v in layout] == ["gv0"], "layout volumes %r" % layout)
    check(layout[0]["bricks"] == [{"host": "Storage.esxi2", "path": "/data/brick1/gv0"},
                                  {"host": "Storage2.esxi2", "path": "/data/brick1/gv0"}], "layout bricks")
finally:
    shutil.rmtree(base)
check(agent["_gluster_layout"]("/nonexistent/glusterd") == [], "no glusterd")

# The op on a client, with faked mounts and name resolution.
agent["_mounts"] = lambda: [
    {"source": "Storage3.esxi2:/gv0", "target": "/ceph", "fstype": "fuse.glusterfs", "options": "rw", "root": "/",
     "dev": "0:60"},
    {"source": "/dev/sda1", "target": "/", "fstype": "ext4", "options": "rw", "root": "/", "dev": "8:1"}]
agent["_statvfs_all"] = lambda targets, timeout=5.0: {t: {"size": 100, "used": 10, "avail": 90, "files": 1,
                                                           "files_free": 1} for t in targets}
agent["_resolve"] = lambda name: {"Storage3.esxi2": ["10.55.1.104"], "Storage2.esxi2": ["10.55.1.105"]}.get(name, [])
agent["_own_addresses"] = lambda: ["10.55.1.112"]
agent["_fstab_backup_servers"] = lambda target: ["Storage2.esxi2"]
agent["_gluster_processes"] = lambda: []
agent["_gluster_layout"] = lambda base="/var/lib/glusterd/vols": []
r = agent["op_glusterfs"]({})
check(r["addresses"] == ["10.55.1.112"] and "server" not in r, "client only")
m = r["mounts"]
check(len(m) == 1 and m[0]["volume"] == "gv0" and m[0]["servers"] == ["Storage3.esxi2"], "mount %r" % m)
check(m[0]["backup_servers"] == ["Storage2.esxi2"] and m[0]["resolved"]["Storage2.esxi2"] == ["10.55.1.105"],
      "backup server resolved")
check(m[0]["used"] == 10, "mount usage")

# Entries at the top of a mount that can't be looked at.
import errno
base = tempfile.mkdtemp(prefix="magshell-gluster-", dir=sys.argv[2] if len(sys.argv) > 2 else None)
try:
    for d in ("jenkins", "eldata", "mastodon-redis"):
        os.makedirs(os.path.join(base, "mount", d))
    real_lstat = os.lstat

    def lstat(path, *a, **k):
        if os.path.basename(path) in ("jenkins", "mastodon-redis"):
            raise OSError(errno.ENOTCONN, "Transport endpoint is not connected")
        return real_lstat(path, *a, **k)

    os.lstat = lstat
    try:
        res = agent["_entry_problems"](os.path.join(base, "mount"))
    finally:
        os.lstat = real_lstat
    check(res["checked"] == 3 and "incomplete" not in res, "entries checked %r" % res)
    check(sorted(p["name"] for p in res["problems"]) == ["jenkins", "mastodon-redis"], "problem entries")
    check(res["problems"][0]["errno"] == "ENOTCONN" and "not connected" in res["problems"][0]["error"], "errno")

    # Bricks: the same entry on two bricks of this host, one a little different.
    for brick, extra in (("b1", 0), ("b2", 1)):
        d = os.path.join(base, brick, "jenkins", "jobs")
        os.makedirs(d)
        for i in range(3 + extra):
            with open(os.path.join(d, "f%d" % i), "w") as f:
                f.write("x" * 100)
        os.utime(os.path.join(d, "f0"), (1796000000 + extra, 1796000000 + extra))
    os.makedirs(os.path.join(base, "b1", ".glusterfs"))
    agent["_gluster_processes"] = lambda: [
        {"kind": "brick", "volume": "gv0", "host": "Storage.esxi2", "path": os.path.join(base, "b1"), "pid": 1},
        {"kind": "brick", "volume": "other", "host": "Storage.esxi2", "path": "/nowhere", "pid": 2}]
    agent["_gluster_layout"] = lambda base_dir="/var/lib/glusterd/vols": [
        {"name": "gv0", "bricks": [{"host": "Storage.esxi2", "path": os.path.join(base, "b2")},
                                   {"host": "Storage2.esxi2", "path": "/data/brick1/gv0"}]}]
    agent["_own_addresses"] = lambda: ["10.55.1.101"]
    agent["_resolve"] = lambda name: {"Storage.esxi2": ["10.55.1.101"], "Storage2.esxi2": ["10.55.1.105"]}.get(name, [])
    r = agent["op_gluster_inspect"]({"volume": "gv0", "path": "/jenkins"})
    check(r["path"] == "/jenkins" and len(r["bricks"]) == 2, "inspect bricks %r" % r)
    b1, b2 = sorted(r["bricks"], key=lambda b: b["brick"])
    check(b1["running"] and not b2["running"] and b1["exists"] and b2["exists"], "running / exists")
    check(b1["type"] == "directory" and b1["files"] == 3 and b1["dirs"] == 1 and b1["bytes"] == 300, "b1 %r" % b1)
    check(b2["files"] == 4 and b2["bytes"] == 400, "b2 %r" % b2)
    check(b1["newest"] >= b1["mtime"] and b1["newest_path"].startswith("jobs"), "newest")
    os.makedirs(os.path.join(base, "b1", ".glusterfs", "00", "11"))
    with open(os.path.join(base, "b1", ".glusterfs", "00", "11", "gfid-link"), "w") as f:
        f.write("y" * 1000)
    r = agent["op_gluster_inspect"]({"volume": "gv0", "path": "/"})
    root1 = sorted(r["bricks"], key=lambda b: b["brick"])[0]
    check(root1["files"] == 3 and root1["bytes"] == 300, ".glusterfs left out at the root %r" % root1)
    r = agent["op_gluster_inspect"]({"volume": "gv0", "path": "missing"})
    check(all(not b["exists"] for b in r["bricks"]), "missing entry")
    for bad in ("../etc", "/../../etc", ".glusterfs/00"):
        try:
            agent["op_gluster_inspect"]({"volume": "gv0", "path": bad})
            check(False, "refused %s" % bad)
        except ValueError:
            pass
finally:
    shutil.rmtree(base)

# gfid and AFR changelogs, as root would read them.
real = (getattr(os, "listxattr", None), getattr(os, "getxattr", None))
os.listxattr = lambda path, follow_symlinks=True: ["trusted.gfid", "trusted.afr.gv0-client-1", "trusted.afr.dirty",
                                                   "user.other"]
os.getxattr = lambda path, name, follow_symlinks=True: {
    "trusted.gfid": bytes.fromhex("5c7e2a7e1d1b4c8e9a513f1a9f0c2b11"),
    "trusted.afr.gv0-client-1": bytes.fromhex("000000030000000000000001"),
    "trusted.afr.dirty": bytes(12)}[name]
try:
    x = agent["_brick_xattrs"]("/x")
finally:
    os.listxattr, os.getxattr = real
check(x == {"gfid": "5c7e2a7e-1d1b-4c8e-9a51-3f1a9f0c2b11", "afr": {"gv0-client-1": [3, 0, 1]}}, "xattrs %r" % x)

SB = """Brick Storage.esxi2:/data/brick1/gv0
/jenkins
<gfid:aaaaaaaa-1111-2222-3333-444444444444>
Status: Connected
Number of entries in split-brain: 2

Brick Storage2.esxi2:/data/brick1/gv0
Status: Connected
Number of entries in split-brain: 0
"""
sb = agent["_gluster_split_brain"](SB)
check(sb[0]["entries"] == ["/jenkins", "<gfid:aaaaaaaa-1111-2222-3333-444444444444>"] and sb[1]["entries"] == [],
      "split-brain entries")

# Copying a brick's copy into a mount, through the stream ops as magshell relays them.
base = tempfile.mkdtemp(prefix="magshell-gluster-", dir=sys.argv[2] if len(sys.argv) > 2 else None)
try:
    brick, mount = os.path.join(base, "brick"), os.path.join(base, "mount")
    src = os.path.join(brick, "jenkins")
    os.makedirs(os.path.join(src, "jobs", "a b"))
    os.makedirs(os.path.join(mount, "jenkins"))
    with open(os.path.join(src, "config.xml"), "w") as f:
        f.write("<x/>" * 50000)
    with open(os.path.join(src, "jobs", "a b", "log \u00e6.txt"), "w") as f:
        f.write("hello\n")
    os.chmod(os.path.join(src, "jobs", "a b", "log \u00e6.txt"), 0o600)
    os.symlink("config.xml", os.path.join(src, "link"))
    agent["_local_brick"] = lambda volume: {brick} if volume == "gv0" else set()
    agent["_mounts"] = lambda: [{"source": "Storage.esxi2:/gv0", "target": mount, "fstype": "fuse.glusterfs",
                                 "options": "rw", "root": "/", "dev": "0:60"}]

    def relay(path, name, size=65536):
        r = agent["op_brick_read_open"]({"volume": "gv0", "brick": brick, "path": path})
        w = agent["op_mount_write_open"]({"mount": mount, "name": name, "type": r["type"], "mode": r.get("mode")})
        while True:
            chunk = agent["op_stream_read"]({"stream": r["stream"], "size": size})
            if chunk["eof"]:
                check("error" not in chunk, "read ended cleanly %r" % chunk)
                break
            agent["op_stream_write"]({"stream": w["stream"], "data": chunk["data"]})
        agent["op_stream_close"]({"stream": w["stream"], "write": True})
        return r, w

    r, w = relay("/jenkins", "jenkins.from-Storage")
    dest = os.path.join(mount, "jenkins.from-Storage")
    check(r["type"] == "directory" and w["path"] == dest, "copy started")

    def tree(root):
        out = {}
        for d, dirs, files in os.walk(root):
            for n in dirs + files:
                full = os.path.join(d, n)
                st = os.lstat(full)
                content = os.readlink(full) if os.path.islink(full) else (
                    open(full, "rb").read() if os.path.isfile(full) else None)
                out[os.path.relpath(full, root)] = (oct(st.st_mode), content)
        return out

    check(tree(src) == tree(dest), "the copy is the same as the brick's")
    check(agent["_copy_streams"] == {}, "streams closed")

    r, w = relay("/jenkins/config.xml", "config.copy", size=10000)
    check(r["type"] == "file" and open(os.path.join(mount, "config.copy")).read() == "<x/>" * 50000, "file copy")

    # Refused: over an existing name, outside a GlusterFS mount, out of the brick, not a brick.
    def refused(fn, req, what):
        try:
            agent[fn](req)
            check(False, "refused: " + what)
        except (ValueError, OSError):
            pass
    refused("op_mount_write_open", {"mount": mount, "name": "jenkins", "type": "directory"}, "existing name")
    refused("op_mount_write_open", {"mount": base, "name": "x", "type": "directory"}, "not a mount")
    refused("op_mount_write_open", {"mount": mount, "name": "../escape", "type": "directory"}, "leaving the mount")
    refused("op_mount_write_open", {"mount": mount, "name": "nodir/x", "type": "file"}, "missing parent")
    refused("op_brick_read_open", {"volume": "gv0", "brick": brick, "path": "../etc"}, "leaving the brick")
    refused("op_brick_read_open", {"volume": "gv0", "brick": brick, "path": "/"}, "the brick's root")
    refused("op_brick_read_open", {"volume": "gv0", "brick": "/etc", "path": "passwd"}, "not a brick")
    refused("op_brick_read_open", {"volume": "gv0", "brick": brick, "path": "jenkins/link"}, "a symlink")

    # Cancel: tar is stopped, what was written stays for the user to look at.
    r = agent["op_brick_read_open"]({"volume": "gv0", "brick": brick, "path": "/jenkins"})
    w = agent["op_mount_write_open"]({"mount": mount, "name": "cancelled", "type": "directory"})
    agent["op_stream_write"]({"stream": w["stream"],
                              "data": agent["op_stream_read"]({"stream": r["stream"], "size": 1000})["data"]})
    check(agent["op_stream_abort"]({"stream": w["stream"]}) == {"aborted": True,
                                                                  "path": os.path.join(mount, "cancelled")}, "abort")
    check(agent["op_stream_abort"]({"stream": r["stream"]})["aborted"], "abort read")
    check(agent["_copy_streams"] == {} and os.path.isdir(os.path.join(mount, "cancelled")), "after cancel")

    # Cancel while another thread is writing: an orderly error for the writer, nothing else.
    import base64 as b64
    import threading as th
    for kind in ("directory", "file"):
        w = agent["op_mount_write_open"]({"mount": mount, "name": "race-" + kind, "type": kind, "mode": "644"})
        errors, unexpected = [], []
        junk = b64.b64encode(b"\0" * 65536).decode()  # tar sees zero blocks: an end of archive

        def writer():
            for _ in range(200):
                try:
                    agent["op_stream_write"]({"stream": w["stream"], "data": junk})
                except (KeyError, ValueError, OSError) as e:
                    errors.append(e)
                    return
                except Exception as e:
                    unexpected.append(e)
                    return

        t = th.Thread(target=writer)
        t.start()
        agent["op_stream_abort"]({"stream": w["stream"]})
        t.join(30)
        check(not t.is_alive() and not unexpected, "%s: writer ended cleanly %r" % (kind, unexpected))
        check(w["stream"] not in agent["_copy_streams"], "%s: stream gone" % kind)
finally:
    shutil.rmtree(base)

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
