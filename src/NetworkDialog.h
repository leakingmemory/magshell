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

#include "Network.h"

class wxCheckBox;
class wxStaticText;

namespace magshell {

// Each host's network as a tree: bridges (Open vSwitch, Linux, FreeBSD) with
// their ports, tunnels (WireGuard with its peers, GRE, gif, VXLAN, ...), and
// the other interfaces with bond members and VLANs; with every address and
// whether it is public.
class NetworkDialog : public wxDialog {
public:
    NetworkDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;
        NetworkReport report;
        std::string system;
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;

    std::string report() const;

private:
    void rebuild();
    void fillHost(const std::string& host, wxTreeListItem item);
    void addNode(wxTreeListItem parent, const std::string& host, const NetNode& node);
    bool shown(const NetNode& node) const;
    void updateStatus();
    void showDetail();

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;
    std::map<std::string, wxTreeListItem> hostItems_;

    wxTreeListCtrl* tree_ = nullptr;
    wxCheckBox* virtualPorts_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxStaticText* detail_ = nullptr;
};

}  // namespace magshell
