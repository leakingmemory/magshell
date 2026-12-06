// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace magshell {

enum class StorageSeverity { Ok, Warn, Fail };

// One level of a host's storage: a ZFS pool, dataset or vdev, an LVM volume
// group or logical volume, a disk or partition, or a filesystem.
struct StorageNode {
    std::string name;
    std::string type;    // "ZFS pool", "dataset", "LVM volume group", "partition · ext4", ...
    std::string mount;   // where it is mounted, if it is
    std::string detail;  // health, quota, model, what else uses it, ...
    std::optional<std::uint64_t> size, used, avail;  // avail: what is free to use
    StorageSeverity severity = StorageSeverity::Ok;  // its own, or passed up from below
    bool allocation = false;  // usage is space handed out (a volume group), not space filled
    std::vector<StorageNode> children;

    // used / (used + avail), as df: nullopt without both.
    std::optional<double> usage() const;
};

struct StorageReport {
    std::vector<StorageNode> sections;  // ZFS pools, LVM volume groups, Disks, Other filesystems
    std::vector<std::string> notes;     // what couldn't be read, and why
};

// Builds the hierarchy from the agent's `storage` reply.
StorageReport buildStorageReport(const nlohmann::json& result);

// 1536 -> "1.5 KiB"
std::string formatBytes(std::uint64_t bytes);

// A text bar for the usage: "███████░░░ 72%", with a warning sign when it is
// nearly full itself (not for something below it, nor for allocation).
std::string usageBar(const StorageNode& node);

// The worst severity in the tree, and how many nodes have it at least Warn.
StorageSeverity worstSeverity(const StorageNode& node, std::size_t* count = nullptr);

}  // namespace magshell
