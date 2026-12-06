// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Network.h"

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

using nlohmann::json;

namespace magshell {

namespace {

std::string text(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return "";
    if (it->is_string()) return it->get<std::string>();
    return it->dump();
}

void addDetail(NetNode& n, const std::string& d) {
    if (d.empty()) return;
    if (!n.detail.empty()) n.detail += "; ";
    n.detail += d;
}

void raise(NetNode& n, NetSeverity s) {
    if (s > n.severity) n.severity = s;
}

std::string bytes(long long b) {
    const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(b);
    int u = 0;
    while (v >= 1024 && u < 4) v /= 1024, ++u;
    char buf[32];
    std::snprintf(buf, sizeof buf, u == 0 ? "%.0f %s" : "%.1f %s", v, units[u]);
    return buf;
}

const std::set<std::string> kTunnelKinds = {"wireguard", "gre", "gretap", "ip6gre", "ip6gretap", "ipip", "sit",
                                            "ip6tnl", "vxlan", "geneve", "gif", "tun", "tap", "vti", "vti6",
                                            "ovpns", "ovpnc", "erspan"};
const std::set<std::string> kSkipKinds = {"loopback", "pflog", "pfsync", "enc", "ifb", "dummy"};

class Builder {
public:
    explicit Builder(const json& r) : r_(r) {}

    NetworkReport build() {
        NetworkReport report;
        if (const auto it = r_.find("interfaces"); it != r_.end() && it->is_array())
            for (const auto& i : *it) ifaces_[text(i, "name")] = &i;
        if (const auto it = r_.find("routes"); it != r_.end() && it->is_array())
            for (const auto& rt : *it)
                routes_[text(rt, "dev")].push_back(text(rt, "gateway"));
        now_ = r_.value("now", 0LL);
        const json ovs = r_.value("ovs", json());
        if (ovs.is_object()) {
            for (const auto& br : ovs.value("bridges", json::array())) {
                const std::string name = text(br, "name");
                ovsBridges_.push_back(name);
                for (const auto& p : br.value("ports", json::array()))
                    if (p.is_string()) ovsPortOf_[p.get<std::string>()] = name;
            }
            ovsIfaces_ = ovs.value("interfaces", json::object());
        }
        wg_ = r_.value("wireguard", json::object());

        NetNode bridges{"bridges", "", "", {}, "", std::nullopt, "", false, false, NetSeverity::Ok, {}};
        NetNode tunnels{"tunnels", "", "", {}, "", std::nullopt, "", false, false, NetSeverity::Ok, {}};
        NetNode others{"interfaces", "", "", {}, "", std::nullopt, "", false, false, NetSeverity::Ok, {}};

        for (const auto& name : ovsBridges_) bridges.children.push_back(ovsBridge(name));
        for (const auto& [name, i] : ifaces_) {
            if (placed_.count(name) || skip(*i)) continue;
            const std::string kind = text(*i, "kind");
            // Members and VLANs show under what they belong to.
            if (!text(*i, "master").empty() && (ifaces_.count(text(*i, "master")) || ovsMaster(*i))) continue;
            if (!text(*i, "parent").empty() && ifaces_.count(text(*i, "parent"))) continue;
            if (ovsPortOf_.count(name)) continue;
            if (isBridge(*i)) bridges.children.push_back(iface(*i));
            else if (kTunnelKinds.count(kind)) tunnels.children.push_back(iface(*i));
            else others.children.push_back(iface(*i));
        }
        for (NetNode* s : {&bridges, &tunnels, &others}) {
            if (s->children.empty()) continue;
            for (const auto& c : s->children) raise(*s, c.severity);
            report.sections.push_back(std::move(*s));
        }
        const json errors = r_.value("errors", json::object());
        for (const auto& [part, err] : errors.items()) {
            std::string e = err.is_string() ? err.get<std::string>() : err.dump();
            std::string what = part == "ovs" ? "Open vSwitch" : part == "wireguard" ? "WireGuard" : part;
            if (part == "ovs" || part == "wireguard") e += " (needs a superuser connection)";
            report.notes.push_back(what + ": " + e);
        }
        return report;
    }

private:
    bool skip(const json& i) const {
        const std::string kind = text(i, "kind"), name = text(i, "name");
        // ovs-system is Open vSwitch's datapath: its bridges are shown instead, when they can be read.
        if (name == "ovs-system" && !ovsBridges_.empty()) return true;
        return kSkipKinds.count(kind) > 0;
    }

    bool isBridge(const json& i) const {
        const std::string kind = text(i, "kind");
        return kind == "bridge" || kind == "openvswitch";
    }

    bool ovsMaster(const json& i) const { return text(i, "master") == "ovs-system" && ovsBridges_.empty(); }

    static bool isVirtualPort(const json& i) {
        const std::string kind = text(i, "kind"), name = text(i, "name");
        return kind == "veth" || ((kind == "tap" || kind == "tun") && !text(i, "master").empty()) ||
               name.rfind("vnet", 0) == 0 || name.rfind("veth", 0) == 0;
    }

    std::string kindLabel(const json& i) const {
        std::string kind = text(i, "kind");
        if (kind == "openvswitch") kind = "Open vSwitch";
        if (kind == "vlan" && i.contains("vlan")) kind += " " + text(i, "vlan");
        if ((kind == "vxlan" || kind == "geneve") && i.contains("vni")) kind += " vni " + text(i, "vni");
        if (const auto ovs = ovsIfaces_.find(text(i, "name")); ovs != ovsIfaces_.end()) {
            const std::string t = text(*ovs, "type");
            if (!t.empty() && t != "system") kind += " (ovs " + t + ")";
        }
        return kind;
    }

    void addresses(NetNode& n, const json& i) {
        for (const auto& a : i.value("addresses", json::array())) {
            const std::string addr = text(a, "address");
            const std::string scope = addressScope(addr);
            if (scope == "link-local") continue;  // every IPv6 interface has one
            if (scope == "public") n.publicAddress = true;
            std::string s = addr;
            if (a.contains("prefix") && !a["prefix"].is_null()) s += "/" + text(a, "prefix");
            if (!scope.empty()) s += " (" + scope + ")";
            n.addresses.push_back(s);
        }
    }

    NetNode iface(const json& i) {
        const std::string name = text(i, "name");
        placed_.insert(name);
        NetNode n;
        n.name = name;
        n.kind = kindLabel(i);
        n.state = text(i, "state");
        n.mac = text(i, "mac");
        if (i.contains("mtu") && i["mtu"].is_number_integer()) n.mtu = i["mtu"].get<int>();
        n.virtualPort = isVirtualPort(i);
        addresses(n, i);
        addDetail(n, text(i, "description"));
        if (const auto r = routes_.find(name); r != routes_.end())
            for (const auto& gw : r->second) addDetail(n, "default route" + (gw.empty() ? "" : " via " + gw));
        const std::string local = text(i, "tunnel_local"), remote = text(i, "tunnel_remote");
        if (!remote.empty()) addDetail(n, (local.empty() ? "" : local + " ") + "→ " + remote);
        if (text(i, "kind") == "vlan" && !text(i, "parent").empty() && !text(i, "master").empty())
            addDetail(n, "on " + text(i, "parent"));
        // No link where one is expected: a cable, a switch port, a bond or bridge member.
        if (n.state == "no carrier" && !n.virtualPort) {
            const std::string kind = text(i, "kind");
            if (kind == "ethernet" || kind == "bond" || !text(i, "master").empty() || !n.addresses.empty())
                raise(n, NetSeverity::Warn);
        }
        if (text(i, "kind") == "wireguard") wireguard(n);

        // What hangs under it: bridge and bond members, VLANs on it.
        std::size_t virtualPorts = 0;
        for (const auto& [cname, c] : ifaces_) {
            if (placed_.count(cname) || cname == name) continue;
            const bool member = text(*c, "master") == name;
            const bool vlan = text(*c, "parent") == name && text(*c, "master").empty();
            if (!member && !vlan) continue;
            NetNode child = iface(*c);
            if (member && isBridge(i)) virtualPorts += child.virtualPort;
            raise(n, child.severity);
            n.children.push_back(std::move(child));
        }
        if (virtualPorts) addDetail(n, std::to_string(virtualPorts) + " container/VM port" + (virtualPorts == 1 ? "" : "s"));
        return n;
    }

    NetNode ovsBridge(const std::string& name) {
        NetNode n;
        if (const auto i = ifaces_.find(name); i != ifaces_.end()) n = iface(*i->second);
        n.name = name;
        n.kind = "Open vSwitch bridge";
        std::size_t virtualPorts = 0;
        for (const auto& [port, br] : ovsPortOf_) {
            if (br != name || port == name) continue;
            NetNode child;
            if (const auto i = ifaces_.find(port); i != ifaces_.end()) {
                child = iface(*i->second);
            } else {
                child.name = port;  // a port with no kernel interface: a tunnel or patch port
                child.kind = "ovs port";
                if (const auto o = ovsIfaces_.find(port); o != ovsIfaces_.end() && !text(*o, "type").empty())
                    child.kind = "ovs " + text(*o, "type");
            }
            if (const auto o = ovsIfaces_.find(port); o != ovsIfaces_.end()) {
                const json opts = o->value("options", json::object());
                if (opts.contains("remote_ip")) addDetail(child, "→ " + text(opts, "remote_ip"));
                if (opts.contains("key")) addDetail(child, "key " + text(opts, "key"));
                if (opts.contains("peer")) addDetail(child, "patched to " + text(opts, "peer"));
            }
            virtualPorts += child.virtualPort;
            raise(n, child.severity);
            n.children.push_back(std::move(child));
        }
        if (virtualPorts) addDetail(n, std::to_string(virtualPorts) + " container/VM port" + (virtualPorts == 1 ? "" : "s"));
        return n;
    }

    void wireguard(NetNode& n) {
        const auto it = wg_.find(n.name);
        if (it == wg_.end()) return;
        if (const std::string port = text(*it, "listen_port"); !port.empty() && port != "0")
            addDetail(n, "listens on " + port);
        for (const auto& p : it->value("peers", json::array())) {
            NetNode peer;
            const std::string endpoint = text(p, "endpoint");
            peer.name = endpoint.empty() ? "(no endpoint yet)" : endpoint;
            peer.kind = "peer";
            for (const auto& ip : split(text(p, "allowed_ips"))) peer.addresses.push_back(ip);
            const std::string key = text(p, "public_key");
            addDetail(peer, "key " + key.substr(0, 10) + "…");
            const long long hs = p.value("latest_handshake", 0LL);
            if (hs <= 0) {
                peer.state = "no handshake";
            } else {
                const long long age = now_ > hs ? now_ - hs : 0;
                peer.state = age <= 180 ? "up" : "idle";
                addDetail(peer, "last handshake " + agoText(age));
                if (!endpoint.empty() && age > 86400) raise(peer, NetSeverity::Warn);
            }
            // A peer we dial that has never answered.
            if (hs <= 0 && !endpoint.empty()) raise(peer, NetSeverity::Warn);
            addDetail(peer, "received " + bytes(p.value("rx", 0LL)) + ", sent " + bytes(p.value("tx", 0LL)));
            raise(n, peer.severity);
            n.children.push_back(std::move(peer));
        }
    }

    static std::vector<std::string> split(const std::string& s) {
        std::vector<std::string> out;
        std::string cur;
        for (char c : s) {
            if (c == ',' || c == ' ') {
                if (!cur.empty()) out.push_back(cur);
                cur.clear();
            } else {
                cur += c;
            }
        }
        if (!cur.empty()) out.push_back(cur);
        return out;
    }

    const json& r_;
    std::map<std::string, const json*> ifaces_;
    std::map<std::string, std::vector<std::string>> routes_;  // dev -> gateways
    std::vector<std::string> ovsBridges_;
    std::map<std::string, std::string> ovsPortOf_;  // port -> bridge
    json ovsIfaces_ = json::object();
    json wg_ = json::object();
    std::set<std::string> placed_;
    long long now_ = 0;
};

bool parseIPv4(const std::string& s, unsigned char out[4]) {
    unsigned a, b, c, d;
    char extra;
    if (std::sscanf(s.c_str(), "%u.%u.%u.%u%c", &a, &b, &c, &d, &extra) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    out[0] = static_cast<unsigned char>(a), out[1] = static_cast<unsigned char>(b);
    out[2] = static_cast<unsigned char>(c), out[3] = static_cast<unsigned char>(d);
    return true;
}

}  // namespace

std::string addressScope(const std::string& address) {
    unsigned char v4[4];
    if (parseIPv4(address, v4)) {
        if (v4[0] == 127) return "loopback";
        if (v4[0] == 10 || (v4[0] == 172 && (v4[1] & 0xf0) == 16) || (v4[0] == 192 && v4[1] == 168)) return "private";
        if (v4[0] == 100 && (v4[1] & 0xc0) == 64) return "CGNAT";
        if (v4[0] == 169 && v4[1] == 254) return "link-local";
        if (v4[0] >= 224 && v4[0] < 240) return "multicast";
        if (v4[0] == 0 || v4[0] >= 240) return "";
        return "public";
    }
    if (address.find(':') == std::string::npos) return "";
    std::string a = address;
    std::transform(a.begin(), a.end(), a.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (a == "::1") return "loopback";
    // The first 16 bits decide the rest.
    const std::string first = a.substr(0, a.find(':'));
    if (first.empty() || first.size() > 4 || first.find_first_not_of("0123456789abcdef") != std::string::npos)
        return "";
    const unsigned v = static_cast<unsigned>(std::stoul(first, nullptr, 16));
    if ((v & 0xffc0) == 0xfe80) return "link-local";
    if ((v & 0xfe00) == 0xfc00) return "private";  // unique local
    if ((v & 0xff00) == 0xff00) return "multicast";
    if ((v & 0xe000) == 0x2000) return "public";
    return "";
}

std::string agoText(long long s) {
    if (s < 90) return std::to_string(s) + " s ago";
    if (s < 90 * 60) return std::to_string((s + 30) / 60) + " min ago";
    if (s < 36 * 3600) return std::to_string((s + 1800) / 3600) + " h ago";
    return std::to_string((s + 43200) / 86400) + " days ago";
}

NetworkReport buildNetworkReport(const json& result) { return Builder(result).build(); }

}  // namespace magshell
