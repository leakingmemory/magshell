# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

# Tests the agent's network op: Linux (ip -j), FreeBSD (ifconfig -a), Open
# vSwitch and WireGuard, with faked tools.
#   python3 agent_network_test.py path/to/agent.py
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

check(agent["_prefix_from_netmask"]("0xffffff00") == 24, "hex netmask")
check(agent["_prefix_from_netmask"]("255.255.0.0") == 16, "dotted netmask")

IP = json.dumps([
    {"ifindex": 1, "ifname": "lo", "flags": ["LOOPBACK", "UP", "LOWER_UP"], "mtu": 65536, "operstate": "UNKNOWN",
     "link_type": "loopback", "address": "00:00:00:00:00:00",
     "addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
    {"ifindex": 2, "ifname": "eno1", "flags": ["BROADCAST", "MULTICAST", "SLAVE", "UP", "LOWER_UP"], "mtu": 1500,
     "operstate": "UP", "link_type": "ether", "address": "3c:ec:ef:00:00:01", "master": "bond0",
     "linkinfo": {"info_slave_kind": "bond"}, "addr_info": []},
    {"ifindex": 3, "ifname": "eno2", "flags": ["BROADCAST", "MULTICAST", "SLAVE", "UP", "NO-CARRIER"], "mtu": 1500,
     "operstate": "DOWN", "link_type": "ether", "address": "3c:ec:ef:00:00:02", "master": "bond0",
     "linkinfo": {"info_slave_kind": "bond"}, "addr_info": []},
    {"ifindex": 4, "ifname": "bond0", "flags": ["BROADCAST", "MULTICAST", "MASTER", "UP", "LOWER_UP"], "mtu": 1500,
     "operstate": "UP", "link_type": "ether", "address": "3c:ec:ef:00:00:01", "ifalias": "uplink",
     "linkinfo": {"info_kind": "bond", "info_data": {"mode": "802.3ad"}},
     "addr_info": [{"family": "inet", "local": "203.0.113.10", "prefixlen": 24},
                   {"family": "inet6", "local": "2001:db8::10", "prefixlen": 64},
                   {"family": "inet6", "local": "fe80::1", "prefixlen": 64}]},
    {"ifindex": 5, "ifname": "bond0.100", "flags": ["BROADCAST", "UP", "LOWER_UP"], "mtu": 1500, "operstate": "UP",
     "link_type": "ether", "address": "3c:ec:ef:00:00:01", "link": "bond0", "master": "br-lan",
     "linkinfo": {"info_kind": "vlan", "info_data": {"protocol": "802.1Q", "id": 100}}, "addr_info": []},
    {"ifindex": 6, "ifname": "br-lan", "flags": ["BROADCAST", "UP", "LOWER_UP"], "mtu": 1500, "operstate": "UP",
     "link_type": "ether", "address": "02:00:00:00:00:06", "linkinfo": {"info_kind": "bridge"},
     "addr_info": [{"family": "inet", "local": "10.0.0.1", "prefixlen": 24}]},
    {"ifindex": 7, "ifname": "vethab12", "flags": ["UP", "LOWER_UP"], "mtu": 1500, "operstate": "UP",
     "link_type": "ether", "address": "aa:aa:aa:aa:aa:aa", "master": "br-lan", "link": "if2",
     "linkinfo": {"info_kind": "veth"}, "addr_info": []},
    {"ifindex": 8, "ifname": "wg0", "flags": ["POINTOPOINT", "NOARP", "UP", "LOWER_UP"], "mtu": 1420,
     "operstate": "UNKNOWN", "link_type": "none", "linkinfo": {"info_kind": "wireguard"},
     "addr_info": [{"family": "inet", "local": "10.99.0.1", "prefixlen": 24}]},
    {"ifindex": 9, "ifname": "br-int", "flags": ["BROADCAST", "UP"], "mtu": 1500, "operstate": "UNKNOWN",
     "link_type": "ether", "address": "02:00:00:00:00:09", "linkinfo": {"info_kind": "openvswitch"},
     "addr_info": [{"family": "inet", "local": "100.64.0.1", "prefixlen": 10}]},
    {"ifindex": 10, "ifname": "gre1", "flags": ["POINTOPOINT", "UP"], "mtu": 1476, "operstate": "UNKNOWN",
     "link_type": "gre", "linkinfo": {"info_kind": "gre", "info_data": {"local": "203.0.113.10",
                                                                         "remote": "198.51.100.7"}},
     "addr_info": []},
    {"ifindex": 11, "ifname": "eth9", "flags": ["BROADCAST"], "mtu": 1500, "operstate": "DOWN",
     "link_type": "ether", "address": "3c:ec:ef:00:00:09", "addr_info": []},
])
ROUTES4 = json.dumps([{"dst": "default", "gateway": "203.0.113.1", "dev": "bond0"}])
WG = ("wg0\tPRIVATEKEYSECRET=\tPUBKEYSERVER=\t51820\toff\n"
      "wg0\tPEERPUB1=\tPRESHAREDSECRET=\t198.51.100.20:51820\t10.99.0.2/32\t1796570000\t1000\t2000\t25\n"
      "wg0\tPEERPUB2=\t(none)\t(none)\t10.99.0.3/32\t0\t0\t0\toff\n")
OVS_IF = json.dumps({"headings": ["name", "type", "options"], "data": [
    ["br-int", "internal", ["map", []]],
    ["vx0", "vxlan", ["map", [["key", "42"], ["remote_ip", "192.0.2.50"]]]],
    ["patch-ex", "patch", ["map", [["peer", "patch-int"]]]]]})


def fake(outputs):
    def run(argv, timeout=20):
        for key, out in outputs:
            if argv[:len(key)] == key:
                return out
        return None, "unexpected %r" % argv
    return run


agent["platform"].system = lambda: "Linux"
agent["_find_tool"] = lambda name: "/usr/bin/" + name
agent["_tool_output"] = fake([
    (["ip", "-j", "-d", "addr"], (IP, None)), (["ip", "-j", "-4"], (ROUTES4, None)), (["ip", "-j", "-6"], ("[]", None)),
    (["wg"], (WG, None)), (["ovs-vsctl", "list-br"], ("br-int\n", None)),
    (["ovs-vsctl", "list-ports"], ("vx0\npatch-ex\n", None)), (["ovs-vsctl", "-f"], (OVS_IF, None))])
r = agent["op_network"]({})
check(r["errors"] == {}, "errors %r" % r["errors"])
by = {i["name"]: i for i in r["interfaces"]}
check(by["lo"]["kind"] == "loopback" and by["eno1"]["kind"] == "ethernet", "kinds")
check(by["eno1"]["master"] == "bond0" and by["eno2"]["state"] == "no carrier", "bond member, no carrier")
check(by["bond0"]["kind"] == "bond" and by["bond0"]["description"] == "uplink", "bond")
check([a["address"] for a in by["bond0"]["addresses"]] == ["203.0.113.10", "2001:db8::10", "fe80::1"], "addresses")
check(by["bond0.100"]["vlan"] == 100 and by["bond0.100"]["parent"] == "bond0" and by["bond0.100"]["master"] == "br-lan",
      "vlan")
check(by["vethab12"]["parent"] == "" and by["vethab12"]["kind"] == "veth", "veth's link isn't a parent")
check(by["wg0"]["kind"] == "wireguard" and by["wg0"]["state"] == "up" and by["wg0"]["mac"] == "", "wireguard")
check(by["gre1"]["tunnel_remote"] == "198.51.100.7" and by["gre1"]["tunnel_local"] == "203.0.113.10", "gre")
check(by["eth9"]["state"] == "down (disabled)", "admin down")
check(r["routes"] == [{"family": "inet", "gateway": "203.0.113.1", "dev": "bond0"}], "routes %r" % r["routes"])
wg = r["wireguard"]["wg0"]
check(wg["listen_port"] == "51820" and len(wg["peers"]) == 2, "wg peers")
check(wg["peers"][0]["endpoint"] == "198.51.100.20:51820" and wg["peers"][0]["latest_handshake"] == 1796570000,
      "wg peer")
check(wg["peers"][1]["endpoint"] == "" and wg["peers"][1]["latest_handshake"] == 0, "wg peer without endpoint")
check("SECRET" not in json.dumps(r), "no private or preshared keys")
ovs = r["ovs"]
check(ovs["bridges"] == [{"name": "br-int", "ports": ["vx0", "patch-ex"]}], "ovs bridges")
check(ovs["interfaces"]["vx0"] == {"type": "vxlan", "options": {"key": "42", "remote_ip": "192.0.2.50"}}, "ovs vxlan")
check(ovs["interfaces"]["patch-ex"]["options"]["peer"] == "patch-int", "ovs patch")

IFCONFIG = """em0: flags=8863<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tdescription: uplink
\toptions=4e504bb<RXCSUM,TXCSUM>
\tether 00:25:90:aa:bb:01
\tinet 198.51.100.2 netmask 0xffffff00 broadcast 198.51.100.255
\tinet6 fe80::225:90ff:feaa:bb01%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8:1::2 prefixlen 64
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
\tnd6 options=21<PERFORMNUD,AUTO_LINKLOCAL>
em1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:02
\tmedia: Ethernet autoselect
\tstatus: no carrier
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tgroups: lo
lagg0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 00:25:90:aa:bb:03
\tlaggproto lacp lagghash l2,l3,l4
\tlaggport: igb0 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tlaggport: igb1 flags=1c<ACTIVE,COLLECTING,DISTRIBUTING>
\tgroups: lagg
\tstatus: active
igb0: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:03
\tstatus: active
igb1: flags=8843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 00:25:90:aa:bb:03
\tstatus: active
vlan20: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 00:25:90:aa:bb:03
\tinet 192.168.20.1 netmask 0xffffff00 broadcast 192.168.20.255
\tgroups: vlan
\tvlan: 20 vlanproto: 802.1q vlanpcp: 0 parent interface: lagg0
\tstatus: active
bridge0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\tether 58:9c:fc:10:ff:aa
\tinet 10.10.0.1 netmask 0xffff0000 broadcast 10.10.255.255
\tid 00:00:00:00:00:00 priority 32768 hellotime 2 fwddelay 15
\tmember: epair0a flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\t        ifmaxaddr 0 port 9 priority 128 path cost 2000
\tmember: em1 flags=143<LEARNING,DISCOVER,AUTOEDGE,AUTOPTP>
\tgroups: bridge
epair0a: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> metric 0 mtu 1500
\tether 02:3c:1a:00:00:0a
\tgroups: epair
\tstatus: active
gif0: flags=1008051<UP,POINTOPOINT,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 1280
\ttunnel inet 198.51.100.2 --> 203.0.113.99
\tinet6 2001:db8:ff::1 prefixlen 64
\tgroups: gif
wg0: flags=10080c1<UP,RUNNING,NOARP,MULTICAST,LOWER_UP> metric 0 mtu 1420
\tinet 10.99.0.5 netmask 0xffffff00
\tgroups: wg
"""
NETSTAT4 = """Routing tables

Internet:
Destination        Gateway            Flags         Netif Expire
default            198.51.100.1       UGS             em0
10.10.0.0/16       link#9             U           bridge0
"""
agent["platform"].system = lambda: "FreeBSD"
agent["_find_tool"] = lambda name: "/sbin/" + name if name in ("ifconfig", "netstat") else None
agent["_tool_output"] = fake([(["ifconfig"], (IFCONFIG, None)), (["netstat", "-rn", "-f", "inet"], (NETSTAT4, None)),
                              (["netstat", "-rn", "-f", "inet6"], ("", None))])
r = agent["op_network"]({})
check(r["errors"] == {}, "freebsd errors %r" % r["errors"])
by = {i["name"]: i for i in r["interfaces"]}
check(by["em0"]["kind"] == "ethernet" and by["em0"]["description"] == "uplink" and by["em0"]["state"] == "up", "em0")
check([(a["address"], a["prefix"]) for a in by["em0"]["addresses"]] ==
      [("198.51.100.2", 24), ("fe80::225:90ff:feaa:bb01", 64), ("2001:db8:1::2", 64)], "em0 addresses")
check(by["em1"]["state"] == "no carrier" and by["em1"]["master"] == "bridge0", "em1")
check(by["lo0"]["kind"] == "loopback", "lo0")
check(by["lagg0"]["kind"] == "bond" and by["igb0"]["master"] == "lagg0", "lagg")
check(by["vlan20"]["kind"] == "vlan" and by["vlan20"]["vlan"] == 20 and by["vlan20"]["parent"] == "lagg0", "vlan")
check(by["bridge0"]["kind"] == "bridge" and by["bridge0"]["members"] == ["epair0a", "em1"], "bridge")
check(by["bridge0"]["addresses"][0]["prefix"] == 16, "bridge prefix")
check(by["epair0a"]["kind"] == "veth" and by["epair0a"]["master"] == "bridge0", "epair")
check(by["gif0"]["kind"] == "gif" and by["gif0"]["tunnel_remote"] == "203.0.113.99", "gif")
check(by["wg0"]["kind"] == "wireguard", "wg")
check(r["routes"] == [{"family": "inet", "gateway": "198.51.100.1", "dev": "em0"}], "freebsd routes")

print("all tests passed" if failures == 0 else "%d failures" % failures)
sys.exit(1 if failures else 0)
