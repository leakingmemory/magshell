// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include <nlohmann/json.hpp>

class wxButton;
class wxChoice;
class wxGauge;
class wxStaticText;
class wxTextCtrl;

namespace magshell {

class Connection;

// What to copy where: one brick's copy of an entry, into a client's mount
// of the volume under a new name.
struct BrickCopyPlan {
    std::string volume;
    std::string entry;        // the path in the volume, "/jenkins"
    std::string sourceHost;   // the inventory host with the brick
    std::string sourceName;   // "Storage.esxi2:/data/brick1/gv0"
    std::string brick;        // "/data/brick1/gv0"
    std::string destHost;     // the inventory host with the mount
    std::string mount;        // "/ceph"
    std::string name;         // the new name inside the mount, "jenkins.from-Storage"
    std::uint64_t expectedBytes = 0, expectedFiles = 0;
};

// A client's mount of the volume, to copy into.
struct ClientMount {
    std::string host, target;
};

// The suggested new name: the entry's path with ".from-<server>" added.
std::string suggestedCopyName(const std::string& entry, const std::string& server);

// Asks where to copy a brick's copy to: which client's mount, and the new name.
class BrickCopySetupDialog : public wxDialog {
public:
    BrickCopySetupDialog(wxWindow* parent, BrickCopyPlan plan, const std::vector<ClientMount>& mounts);
    BrickCopyPlan plan() const;

private:
    BrickCopyPlan plan_;
    std::vector<ClientMount> mounts_;
    wxChoice* mount_ = nullptr;
    wxTextCtrl* name_ = nullptr;
};

// Relays the copy between the two hosts' agents and shows how far it is.
class BrickCopyDialog : public wxDialog {
public:
    BrickCopyDialog(wxWindow* parent, BrickCopyPlan plan, std::function<Connection*(const std::string&)> connection);

    void start();

private:
    void request(const std::string& host, nlohmann::json req, std::function<void(const nlohmann::json&)> onResult);
    void pump();
    void fail(const std::string& what);
    void finish(const nlohmann::json& closed);
    void cancel();
    void updateProgress();

    BrickCopyPlan plan_;
    std::function<Connection*(const std::string&)> connection_;
    std::string readStream_, writeStream_, type_, mode_, destPath_;
    std::deque<std::string> chunks_;  // base64, read but not yet written
    bool reading_ = false, writing_ = false, eof_ = false, closing_ = false, over_ = false;
    std::uint64_t read_ = 0, written_ = 0;
    std::chrono::steady_clock::time_point started_;
    // Replies arrive on the connections' threads. They hold this weakly (a
    // std::weak_ptr is safe to copy and drop on any thread, a wxWeakRef is
    // not) and use it on the GUI thread only while the window lives.
    std::shared_ptr<BrickCopyDialog*> alive_;

    wxStaticText* what_ = nullptr;
    wxStaticText* progress_ = nullptr;
    wxGauge* gauge_ = nullptr;
    wxButton* button_ = nullptr;
};

}  // namespace magshell
