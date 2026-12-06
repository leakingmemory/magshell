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

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
