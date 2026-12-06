// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace magshell {

using VarMap = std::map<std::string, std::string>;

struct Group {
    std::string name;
    std::vector<std::string> hosts;     // direct members, in file order
    std::vector<std::string> children;  // child group names, in file order
    VarMap vars;
};

// An Ansible inventory parsed from the INI format.
//
// Follows Ansible's semantics: every group is implicitly a child of "all",
// and hosts that belong to no group other than "all" end up in "ungrouped".
class Inventory {
public:
    // Parses INI-format inventory text. `source` is only used in warnings.
    void parseIni(const std::string& text, const std::string& source = "<string>");

    // Loads a file, or every inventory file in a directory (like Ansible does).
    // Returns false if nothing could be loaded; see warnings() for details.
    bool load(const std::filesystem::path& path);

    // Groups with no parent other than "all", in first-seen order.
    // Includes "ungrouped" last if it has any hosts.
    std::vector<std::string> topLevelGroups() const;

    const Group* group(const std::string& name) const;
    // Every user-defined group, in first-seen order.
    const std::vector<std::string>& groupNames() const { return groupOrder_; }
    const VarMap* hostVars(const std::string& host) const;

    // The variables that apply to a host, merged the way Ansible does:
    // all:vars, then group vars from least to most specific (parents before
    // children, ties by name), then the host's own variables.
    VarMap effectiveVars(const std::string& host) const;

    std::size_t hostCount() const { return hostVars_.size(); }
    // Number of user-defined groups (excludes the implicit "all"/"ungrouped").
    std::size_t groupCount() const;

    const std::vector<std::string>& warnings() const { return warnings_; }

    // Expands Ansible host range patterns, e.g. "web[01:03].lan" or "db-[a:c]".
    static std::vector<std::string> expandHostPattern(const std::string& pattern);

private:
    Group& ensureGroup(const std::string& name);
    void addHost(const std::string& groupName, const std::string& host, const VarMap& vars);

    std::map<std::string, Group> groups_;
    std::vector<std::string> groupOrder_;
    std::map<std::string, VarMap> hostVars_;
    std::set<std::string> groupedHosts_;  // hosts that are members of some real group
    std::vector<std::string> ungrouped_;
    VarMap allVars_;
    VarMap ungroupedVars_;
    std::vector<std::string> warnings_;
};

// Splits a string into words like a shell would (quotes, backslashes inside quotes),
// stopping at a '#' that starts a word.
std::vector<std::string> splitArgs(const std::string& line);

// Files in an inventory directory that Ansible skips (backups, dotfiles, .cfg, ...).
bool isIgnoredInventoryFile(const std::filesystem::path& p);

// Expands a leading '~' to $HOME.
std::string expandUser(const std::string& path);

// Figures out which inventory Ansible would use by default:
// $ANSIBLE_INVENTORY, then `inventory` in ansible.cfg ($ANSIBLE_CONFIG,
// ./ansible.cfg, ~/.ansible.cfg, /etc/ansible/ansible.cfg), then /etc/ansible/hosts.
std::filesystem::path defaultInventoryPath();

}  // namespace magshell
