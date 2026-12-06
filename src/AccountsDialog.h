// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "AccountAudit.h"

class wxCheckBox;
class wxChoice;
class wxListView;
class wxStaticText;

namespace magshell {

// Every account on the hosts connected as superuser: whether it has a
// password, how it can log in (console, ssh password, ssh key), and what is
// worth a closer look (empty passwords, weak hashes, a second uid 0, ...).
class AccountsDialog : public wxDialog {
public:
    AccountsDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;     // empty on success
        HostAccounts accounts;
        bool skipped = false;  // `error` says why the host wasn't read (not superuser, ...)
    };
    void setLoading();
    void setResult(const std::string& host, HostResult result);
    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;  // re-read every host; results come via setResult

    // Plain-text report of the rows the filters let through, for the clipboard.
    std::string report() const;

private:
    struct Row {
        std::string host;
        const LoginAccount* account = nullptr;  // null: a message row (`note`)
        AccountAssessment assessment;
        std::string note;
        bool skipped = false;
    };
    std::vector<Row> rows() const;
    void rebuild();
    void refillHosts();
    void showDetail();

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: reading
    std::vector<Row> shown_;

    wxChoice* hostFilter_ = nullptr;
    wxChoice* showFilter_ = nullptr;
    wxCheckBox* system_ = nullptr;
    wxListView* list_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxStaticText* detail_ = nullptr;
};

}  // namespace magshell
