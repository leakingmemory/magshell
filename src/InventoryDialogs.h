// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "Inventory.h"

class wxChoice;
class wxStaticText;
class wxTextCtrl;

namespace magshell {

// Checks an addition against the inventory without making it: returns an
// error, or a description of where it would go.
struct InventoryCheck {
    std::string error;
    std::string where;
};

// Asks for a new group's name and parent group.
class AddGroupDialog : public wxDialog {
public:
    using Check = std::function<InventoryCheck(const std::string& name, const std::string& parent)>;
    AddGroupDialog(wxWindow* parent, const std::vector<std::string>& groups, const std::string& parentGroup,
                   Check check);

    std::string name() const;
    std::string parentGroup() const;  // empty: top level

private:
    void validate();
    std::vector<std::string> groups_;
    Check check_;
    wxTextCtrl* name_ = nullptr;
    wxChoice* parent_ = nullptr;
    wxStaticText* preview_ = nullptr;
};

// Asks for a new host: name, group and the usual connection variables.
class AddHostDialog : public wxDialog {
public:
    using Check = std::function<InventoryCheck(const std::string& name, const std::string& group,
                                               const VarMap& vars)>;
    AddHostDialog(wxWindow* parent, const std::vector<std::string>& groups, const std::string& group, Check check);

    std::string name() const;
    std::string group() const;  // empty: ungrouped
    // The variables entered; sets `error` if the extra variables don't parse.
    VarMap vars(std::string* error = nullptr) const;

private:
    void validate();
    std::vector<std::string> groups_;
    Check check_;
    wxTextCtrl* name_ = nullptr;
    wxChoice* group_ = nullptr;
    wxTextCtrl* address_ = nullptr;
    wxTextCtrl* user_ = nullptr;
    wxTextCtrl* port_ = nullptr;
    wxTextCtrl* extra_ = nullptr;
    wxStaticText* preview_ = nullptr;
};

}  // namespace magshell
