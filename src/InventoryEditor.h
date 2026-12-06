// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <filesystem>
#include <string>
#include <vector>

#include "Inventory.h"

namespace magshell {

// The INI files of an inventory as text, edited in place: additions are
// inserted into the existing sections, so comments, ordering, spacing and
// anything this program doesn't understand are kept as written.
class InventoryEditor {
public:
    // Reads a file, or the inventory files in a directory, like Inventory::load.
    // Returns false if nothing could be read (see warnings()).
    bool load(const std::filesystem::path& path);
    // An in-memory inventory for a file that doesn't exist yet (for tests);
    // save() writes it to `path` once edited.
    void loadText(const std::filesystem::path& path, std::string text);

    // Parses the current (possibly edited) text.
    Inventory inventory() const;
    const std::vector<std::string>& warnings() const { return warnings_; }

    // Adds `name` as a group: under `parent`'s [parent:children] section, or
    // as an empty [name] section if `parent` is empty or "all".
    // Returns an error message, or empty on success.
    std::string addGroup(const std::string& name, const std::string& parent);
    // Adds a host line ("name key=value ...") to `group`'s hosts section
    // ("ungrouped" or empty for none).
    std::string addHost(const std::string& name, const std::string& group, const VarMap& vars);

    bool modified() const;
    // Writes the changed files atomically. Refuses (and writes nothing) if any
    // of them changed on disk since it was read. Returns an error, or empty.
    std::string save();

    // The host line addHost would write.
    static std::string hostLine(const std::string& name, const VarMap& vars);
    static bool isValidGroupName(const std::string& name);
    static std::string checkHostName(const std::string& name);  // error, or empty

private:
    struct File {
        std::filesystem::path path;
        std::string text;   // current, with edits
        std::string disk;   // as read; compared before saving
        bool exists = true;
    };
    std::vector<File> files_;
    std::vector<std::filesystem::path> yamlFiles_;
    std::vector<std::string> warnings_;
    std::filesystem::path root_;

    File* fileWithSection(const std::string& group, bool hostsOnly);
    File* defaultFile();
};

}  // namespace magshell
