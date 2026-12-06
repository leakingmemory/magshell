// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "Containers.h"

class wxButton;
class wxCheckBox;
class wxListView;
class wxStaticText;

namespace magshell {

// The docker and podman containers on the hosts: running ones, and with an
// option the stopped ones too; opens a shell inside one, or follows its log.
class ContainersDialog : public wxDialog {
public:
    ContainersDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;  // empty on success
        HostContainers containers;
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;
    std::function<void(const std::string& host, const ContainerInfo&)> onShell;
    std::function<void(const std::string& host, const ContainerInfo&)> onLogs;

private:
    struct Row {
        std::string host;
        const ContainerInfo* container = nullptr;  // null: a message row
        std::string note;
    };
    void rebuild();
    void updateButtons();  // and the detail line
    const Row* selected() const;

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: reading
    std::vector<Row> shown_;

    wxCheckBox* stopped_ = nullptr;
    wxListView* list_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxStaticText* detail_ = nullptr;  // the selected row in full
    wxButton* shell_ = nullptr;
    wxButton* logs_ = nullptr;
};

}  // namespace magshell
