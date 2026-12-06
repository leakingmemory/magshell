// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Network hierarchy: bridges, tunnels and interfaces from the agent's reply.
#include <iostream>
#include <string>

#include "Network.h"

using namespace magshell;
using nlohmann::json;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static const NetNode* find(const NetNode& n, const std::string& name) {
    if (n.name == name) return &n;
    for (const auto& c : n.children)
        if (const auto* f = find(c, name)) return f;
    return nullptr;
}

static const NetNode* section(const NetworkReport& r, const std::string& name) {
    for (const auto& s : r.sections)
        if (s.name == name) return &s;
    return nullptr;
}

static bool contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

// What the agent reported for a Linux host (tests/agent_network_test.py's sample).
static const char* kLinux = R"J({"system": "Linux", "now": 1796570100, "errors": {}, "routes": [{"family": "inet", "gateway": "203.0.113.1", "dev": "bond0"}], "interfaces": [{"name": "lo", "kind": "loopback", "state": "up", "mtu": 65536, "mac": "", "master": "", "parent": "", "description": "", "addresses": [{"family": "inet", "address": "127.0.0.1", "prefix": 8}]}, {"name": "eno1", "kind": "ethernet", "state": "up", "mtu": 1500, "mac": "3c:ec:ef:00:00:01", "master": "bond0", "parent": "", "description": "", "addresses": []}, {"name": "eno2", "kind": "ethernet", "state": "no carrier", "mtu": 1500, "mac": "3c:ec:ef:00:00:02", "master": "bond0", "parent": "", "description": "", "addresses": []}, {"name": "bond0", "kind": "bond", "state": "up", "mtu": 1500, "mac": "3c:ec:ef:00:00:01", "master": "", "parent": "", "description": "uplink", "addresses": [{"family": "inet", "address": "203.0.113.10", "prefix": 24}, {"family": "inet6", "address": "2001:db8::10", "prefix": 64}, {"family": "inet6", "address": "fe80::1", "prefix": 64}]}, {"name": "bond0.100", "kind": "vlan", "state": "up", "mtu": 1500, "mac": "3c:ec:ef:00:00:01", "master": "br-lan", "parent": "bond0", "description": "", "addresses": [], "vlan": 100}, {"name": "br-lan", "kind": "bridge", "state": "up", "mtu": 1500, "mac": "02:00:00:00:00:06", "master": "", "parent": "", "description": "", "addresses": [{"family": "inet", "address": "10.0.0.1", "prefix": 24}]}, {"name": "vethab12", "kind": "veth", "state": "up", "mtu": 1500, "mac": "aa:aa:aa:aa:aa:aa", "master": "br-lan", "parent": "", "description": "", "addresses": []}, {"name": "wg0", "kind": "wireguard", "state": "up", "mtu": 1420, "mac": "", "master": "", "parent": "", "description": "", "addresses": [{"family": "inet", "address": "10.99.0.1", "prefix": 24}]}, {"name": "br-int", "kind": "openvswitch", "state": "up", "mtu": 1500, "mac": "02:00:00:00:00:09", "master": "", "parent": "", "description": "", "addresses": [{"family": "inet", "address": "100.64.0.1", "prefix": 10}]}, {"name": "gre1", "kind": "gre", "state": "up", "mtu": 1476, "mac": "", "master": "", "parent": "", "description": "", "addresses": [], "tunnel_local": "203.0.113.10", "tunnel_remote": "198.51.100.7"}, {"name": "eth9", "kind": "ethernet", "state": "down (disabled)", "mtu": 1500, "mac": "3c:ec:ef:00:00:09", "master": "", "parent": "", "description": "", "addresses": []}], "ovs": {"bridges": [{"name": "br-int", "ports": ["vx0", "patch-ex"]}], "interfaces": {"br-int": {"type": "internal", "options": {}}, "vx0": {"type": "vxlan", "options": {"key": "42", "remote_ip": "192.0.2.50"}}, "patch-ex": {"type": "patch", "options": {"peer": "patch-int"}}}}, "wireguard": {"wg0": {"public_key": "PUBKEYSERVER=", "listen_port": "51820", "peers": [{"public_key": "PEERPUB1=", "endpoint": "198.51.100.20:51820", "allowed_ips": "10.99.0.2/32", "latest_handshake": 1796570000, "rx": 1000, "tx": 2000}, {"public_key": "PEERPUB2=", "endpoint": "", "allowed_ips": "10.99.0.3/32", "latest_handshake": 0, "rx": 0, "tx": 0}]}}})J";

int main() {
    CHECK(addressScope("10.1.2.3") == "private");
    CHECK(addressScope("172.16.0.1") == "private" && addressScope("172.32.0.1") == "public");
    CHECK(addressScope("192.168.1.1") == "private" && addressScope("8.8.8.8") == "public");
    CHECK(addressScope("100.64.0.1") == "CGNAT" && addressScope("100.128.0.1") == "public");
    CHECK(addressScope("169.254.1.1") == "link-local" && addressScope("127.0.0.1") == "loopback");
    CHECK(addressScope("2001:db8::1") == "public" && addressScope("fd00::1") == "private");
    CHECK(addressScope("FE80::1") == "link-local" && addressScope("::1") == "loopback");
    CHECK(addressScope("ff02::1") == "multicast" && addressScope("not an address").empty());
    CHECK(agoText(100) == "100 s ago" || agoText(100) == "2 min ago");
    CHECK(agoText(3 * 86400) == "3 days ago");

    const NetworkReport r = buildNetworkReport(json::parse(kLinux));
    CHECK(r.notes.empty());
    CHECK(r.sections.size() == 3);
    const NetNode* bridges = section(r, "bridges");
    const NetNode* tunnels = section(r, "tunnels");
    const NetNode* ifaces = section(r, "interfaces");
    CHECK(bridges && tunnels && ifaces);

    // Open vSwitch: its ports, including ones with no kernel interface.
    const NetNode* brInt = find(*bridges, "br-int");
    CHECK(brInt && brInt->kind == "Open vSwitch bridge" && brInt->addresses.size() == 1);
    CHECK(brInt->addresses[0] == "100.64.0.1/10 (CGNAT)");
    const NetNode* vx0 = find(*brInt, "vx0");
    CHECK(vx0 && vx0->kind == "ovs vxlan" && contains(vx0->detail, "→ 192.0.2.50") && contains(vx0->detail, "key 42"));
    CHECK(find(*brInt, "patch-ex") && contains(find(*brInt, "patch-ex")->detail, "patched to patch-int"));

    // A Linux bridge with a VLAN on the bond and a container's port.
    const NetNode* brLan = find(*bridges, "br-lan");
    CHECK(brLan && brLan->kind == "bridge" && brLan->children.size() == 2);
    const NetNode* vlan = find(*brLan, "bond0.100");
    CHECK(vlan && vlan->kind == "vlan 100" && contains(vlan->detail, "on bond0"));
    const NetNode* veth = find(*brLan, "vethab12");
    CHECK(veth && veth->virtualPort && contains(brLan->detail, "1 container/VM port"));

    // Tunnels: WireGuard with peers, GRE with its endpoints.
    const NetNode* wg = find(*tunnels, "wg0");
    CHECK(wg && wg->kind == "wireguard" && contains(wg->detail, "listens on 51820") && wg->children.size() == 2);
    const NetNode* peer = find(*wg, "198.51.100.20:51820");
    CHECK(peer && peer->state == "up" && peer->addresses == std::vector<std::string>{"10.99.0.2/32"});
    CHECK(contains(peer->detail, "last handshake 100 s ago") || contains(peer->detail, "last handshake 2 min ago"));
    CHECK(contains(peer->detail, "key PEERPUB1=") && peer->severity == NetSeverity::Ok);
    const NetNode* roadWarrior = find(*wg, "(no endpoint yet)");
    CHECK(roadWarrior && roadWarrior->state == "no handshake" && roadWarrior->severity == NetSeverity::Ok);
    const NetNode* gre = find(*tunnels, "gre1");
    CHECK(gre && contains(gre->detail, "203.0.113.10 → 198.51.100.7"));

    // The uplink: a bond with a member without carrier; no loopback, link-local hidden.
    const NetNode* bond = find(*ifaces, "bond0");
    CHECK(bond && bond->publicAddress && contains(bond->detail, "uplink") &&
          contains(bond->detail, "default route via 203.0.113.1"));
    CHECK(bond->addresses == (std::vector<std::string>{"203.0.113.10/24 (public)", "2001:db8::10/64 (public)"}));
    CHECK(bond->children.size() == 2 && bond->severity == NetSeverity::Warn);
    CHECK(find(*bond, "eno2")->severity == NetSeverity::Warn);
    CHECK(!find(*ifaces, "lo") && find(*ifaces, "eth9") && find(*ifaces, "eth9")->severity == NetSeverity::Ok);
    CHECK(ifaces->children.size() == 2);  // bond0, eth9

    // A peer we dial that never answered; Open vSwitch unreadable without superuser.
    json j = json::parse(kLinux);
    j["wireguard"]["wg0"]["peers"][0]["latest_handshake"] = 0;
    j.erase("ovs");
    j["errors"]["ovs"] = "database connection failed (Permission denied)";
    const NetworkReport r2 = buildNetworkReport(j);
    CHECK(find(*section(r2, "tunnels"), "198.51.100.20:51820")->severity == NetSeverity::Warn);
    CHECK(r2.notes.size() == 1 && contains(r2.notes[0], "needs a superuser connection"));
    CHECK(find(*section(r2, "bridges"), "br-int")->kind == "Open vSwitch");

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
