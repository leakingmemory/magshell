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

#include "BrickCopyDialog.h"
#include "Gluster.h"

class wxButton;
class wxStaticText;

namespace magshell {

// GlusterFS across the selected hosts: each volume with its bricks and the
// clients mounting it, and the servers with their peers; which inventory
// host is which is worked out from names and addresses.
class GlusterDialog : public wxDialog {
public:
    GlusterDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;
        nlohmann::json result;
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;
    // Compare the bricks' copies of `path` in `volume`; `hosts` hold its bricks.
    std::function<void(const std::string& volume, const std::string& path, const std::vector<std::string>& hosts,
                       const std::vector<std::string>& brickOrder, const std::vector<ClientMount>& mounts)>
        onInvestigate;

    std::string report() const;

private:
    void rebuild();
    void addNode(wxTreeListItem parent, const GlusterNode& node, const GlusterNode* section);
    void investigate();
    void updateButtons();
    void showDetail();

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;
    GlusterReport report_;

    wxTreeListCtrl* tree_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxStaticText* detail_ = nullptr;
    wxButton* investigate_ = nullptr;
};

}  // namespace magshell
