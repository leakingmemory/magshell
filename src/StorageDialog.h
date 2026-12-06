// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>
#include <wx/treelist.h>

#include "Storage.h"

class wxCheckBox;
class wxStaticText;

namespace magshell {

// Each host's storage as a tree: ZFS pools (datasets, devices), LVM volume
// groups (volumes, physical volumes), disks down to their filesystems, and
// the filesystems on none of those; with the usage at every level.
class StorageDialog : public wxDialog {
public:
    StorageDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;  // empty on success
        StorageReport report;
        std::string system;
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;  // re-read every host; results come via setResult

    // Plain-text report of what is shown, for the clipboard.
    std::string report() const;

private:
    void rebuild();
    void fillHost(const std::string& host, wxTreeListItem item);
    void addNode(wxTreeListItem parent, const std::string& host, const StorageNode& node);
    void updateStatus();
    void showDetail();

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: reading
    std::map<std::string, wxTreeListItem> hostItems_;

    wxTreeListCtrl* tree_ = nullptr;
    wxCheckBox* problemsOnly_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxStaticText* detail_ = nullptr;
};

}  // namespace magshell
