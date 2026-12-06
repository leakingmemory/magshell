// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <nlohmann/json.hpp>

#include "Storage.h"

namespace magshell {

// A volume, brick, client mount, server or peer in the GlusterFS view.
struct GlusterNode {
    std::string name;
    std::string kind;
    std::string host;   // the inventory host it is (a brick's server, a client, a peer), if known
    std::string state;  // Started, online, running, Connected, ...
    std::string detail;
    std::optional<std::uint64_t> size, used, avail;
    StorageSeverity severity = StorageSeverity::Ok;  // its own, or passed up from below
    std::vector<GlusterNode> children;
};

struct GlusterReport {
    std::vector<GlusterNode> sections;  // one per volume, then the servers
    std::vector<std::string> notes;
    std::size_t involved = 0;           // hosts that are a GlusterFS server or client
};

// Joins the agent's `glusterfs` replies from several inventory hosts into one
// view: each volume with its bricks (on which inventory host, as their names
// and addresses tell) and the clients that mount it, and the servers' peers.
GlusterReport buildGlusterReport(const std::vector<std::pair<std::string, nlohmann::json>>& hosts);

}  // namespace magshell
