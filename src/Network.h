// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace magshell {

enum class NetSeverity { Ok, Warn, Fail };

// One interface (or WireGuard peer, or Open vSwitch port) in a host's network.
struct NetNode {
    std::string name;
    std::string kind;    // "bridge", "Open vSwitch bridge", "vlan 100", "wireguard", "peer", ...
    std::string state;   // up, no carrier, down (disabled), ...
    std::vector<std::string> addresses;  // "203.0.113.10/24 (public)"
    std::string mac;
    std::optional<int> mtu;
    std::string detail;  // description, default route, tunnel endpoints, handshake, ...
    bool virtualPort = false;  // a container's or VM's port on a bridge (veth, tap, epair)
    bool publicAddress = false;
    NetSeverity severity = NetSeverity::Ok;  // its own, or passed up from below
    std::vector<NetNode> children;
};

struct NetworkReport {
    std::vector<NetNode> sections;  // bridges, tunnels, interfaces
    std::vector<std::string> notes;
};

NetworkReport buildNetworkReport(const nlohmann::json& result);

// public, private, CGNAT, link-local, loopback, multicast or "" if it isn't an address.
std::string addressScope(const std::string& address);

// "2 min ago", "3 days ago"
std::string agoText(long long seconds);

}  // namespace magshell
