// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "BrickCopyDialog.h"
#include "Gluster.h"

class wxButton;
class wxListView;
class wxStaticText;
class wxTextCtrl;

namespace magshell {

// One entry of a GlusterFS volume as each brick holds it, side by side:
// files, directories, size, the newest change, and with root the gfid and
// the pending changes each brick holds against the others.
class BrickInspectDialog : public wxDialog {
public:
    BrickInspectDialog(wxWindow* parent, const std::string& volume, const std::string& path,
                       std::vector<std::string> hosts, std::vector<std::string> brickOrder,
                       std::vector<ClientMount> mounts = {});

    void setLoading();
    void setResult(const std::string& host, const std::string& error, const nlohmann::json& result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;
    // Copy the chosen brick's version into a client's mount (the plan is filled in by the user).
    std::function<void(const BrickCopyPlan&)> onCopy;

private:
    void rebuild();
    void copy();

    std::string volume_, path_;
    std::vector<std::string> hosts_, brickOrder_;
    std::vector<ClientMount> mounts_;
    std::vector<BrickVersion> versions_;  // row i
    std::map<std::string, std::optional<std::pair<std::string, nlohmann::json>>> results_;  // error, result

    wxListView* list_ = nullptr;
    wxTextCtrl* findings_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxButton* copy_ = nullptr;
};

}  // namespace magshell
