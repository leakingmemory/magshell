// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "SshAudit.h"

class wxListView;
class wxStaticText;

namespace magshell {

// Shows, per host, whether the SSH key exchange is post-quantum and whether
// the server offers algorithms with known flaws.
class SshAuditDialog : public wxDialog {
public:
    SshAuditDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;  // empty on success
        SshAuditResult audit;
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;  // re-run the audit; results come via setResult

    // Plain-text report for every host, for the clipboard.
    std::string report() const;

private:
    void rebuild();
    void showDetail();
    const std::string* selectedHost() const;

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: running

    wxListView* hostList_ = nullptr;
    wxListView* detail_ = nullptr;
    wxStaticText* about_ = nullptr;  // banner, endpoint and client of the selected host
    wxStaticText* status_ = nullptr;
};

}  // namespace magshell
