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

    // What Investigate looks at: the volume, and a path in it ("" for a volume,
    // or an entry known only by its gfid).
    std::string volume, entry;
    std::string target;  // a client mount's mount point
    bool bricksInOrder = false;  // a volume's bricks are in the volume's order (from the gluster CLI)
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

// One brick's copy of an entry, from the agent's `gluster_inspect`.
struct BrickVersion {
    std::string inventory;  // the host that reported it
    std::string server, brick;
    bool running = false, exists = false, root = false;
    std::string type, error, incomplete, gfid, mode;
    std::uint64_t files = 0, dirs = 0, bytes = 0, unreadable = 0;
    long long mtime = 0, newest = 0;
    std::string newestPath;
    std::vector<std::pair<std::string, std::vector<std::uint32_t>>> afr;  // client name -> data, metadata, entry
    std::string name() const { return server + ":" + brick; }
};
std::vector<BrickVersion> parseBrickVersions(const std::string& inventoryHost, const nlohmann::json& result);

struct InspectFinding {
    StorageSeverity severity;
    std::string text;
};
// What the bricks' versions of an entry say about it. `brickOrder` is the
// volume's bricks as "server:path" in order (afr's client-N is the Nth), or
// empty when it isn't known.
std::vector<InspectFinding> compareBrickVersions(const std::vector<BrickVersion>& versions,
                                                 const std::vector<std::string>& brickOrder);

// "2026-11-18 05:06"
std::string localTimeText(long long epoch);

}  // namespace magshell
