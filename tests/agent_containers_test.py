# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's containers op with faked docker and podman listings.
#   python3 agent_containers_test.py path/to/agent.py
import json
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

DOCKER = "\n".join(json.dumps(c) for c in [
    {"Command": "\"/docker-entrypoint.sh nginx -g 'daemon off;'\"", "CreatedAt": "2026-11-30 10:00:00 +0100 CET",
     "ID": "4f2a9c1b7d3e8f0a1b2c3d4e5f60718293a4b5c6d7e8f9012345678901234567", "Image": "nginx:1.27",
     "Labels": "com.docker.compose.project=web,com.docker.compose.service=nginx", "Names": "web-nginx-1",
     "Ports": "0.0.0.0:80->80/tcp, [::]:80->80/tcp", "State": "running", "Status": "Up 6 days"},
    {"Command": "\"docker-entrypoint.sh postgres\"", "CreatedAt": "2026-11-01 09:00:00 +0100 CET",
     "ID": "aa11bb22cc33dd44", "Image": "postgres:16", "Labels": "", "Names": "olddb", "Ports": "",
     "State": "exited", "Status": "Exited (0) 3 weeks ago"},
])
PODMAN = json.dumps([
    {"Id": "0123456789abcdef0123", "Names": ["toolbox"], "Image": "registry.fedoraproject.org/fedora:41",
     "Command": ["bash"], "Created": 1796500000, "State": "running", "Status": "Up 2 hours",
     "Ports": [{"host_ip": "127.0.0.1", "container_port": 8080, "host_port": 18080, "range": 2, "protocol": "tcp"}],
     "Labels": {"io.podman.compose.project": "dev"}, "PodName": "devpod"},
])
calls = []


def fake(argv, timeout=20):
    calls.append(argv)
    if argv[0] == "docker":
        return DOCKER, None
    return PODMAN, None


agent["_tool_output"] = fake
agent["_find_tool"] = lambda name: "/usr/bin/" + name
agent["_is_podman_shim"] = lambda path: False
r = agent["op_containers"]({})
check([rt["name"] for rt in r["runtimes"]] == ["docker", "podman"], "runtimes")
d = r["runtimes"][0]["containers"]
check(len(d) == 2, "docker containers")
check(d[0]["id"] == "4f2a9c1b7d3e" and d[0]["name"] == "web-nginx-1" and d[0]["project"] == "web", "nginx %r" % d[0])
check(d[0]["command"] == "/docker-entrypoint.sh nginx -g 'daemon off;'", "command unquoted")
check(d[0]["ports"].startswith("0.0.0.0:80->80/tcp") and d[0]["state"] == "running", "ports/state")
check(d[1]["state"] == "exited" and d[1]["project"] == "", "exited")
p = r["runtimes"][1]["containers"][0]
check(p["id"] == "0123456789ab" and p["name"] == "toolbox" and p["command"] == "bash", "podman %r" % p)
check(p["ports"] == "127.0.0.1:18080-18081->8080-8081/tcp", "podman ports %r" % p["ports"])
check(p["project"] == "dev" and p["pod"] == "devpod" and p["created"].startswith("20"), "podman labels")

# Errors per runtime; a podman-docker shim is listed once.
agent["_tool_output"] = lambda argv, timeout=20: (
    (None, "permission denied while trying to connect to the Docker daemon socket") if argv[0] == "docker"
    else ("", None))
r = agent["op_containers"]({})
check(r["runtimes"][0]["error"].startswith("permission denied") and r["runtimes"][1]["containers"] == [], "errors")
agent["_is_podman_shim"] = lambda path: True
r = agent["op_containers"]({})
check([rt["name"] for rt in r["runtimes"]] == ["podman"], "shim")
agent["_find_tool"] = lambda name: None
check(agent["op_containers"]({})["runtimes"] == [], "neither installed")

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
