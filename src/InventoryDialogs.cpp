// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "InventoryDialogs.h"

#include <algorithm>

#include <wx/button.h>
#include <wx/choice.h>
#include <wx/settings.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/textctrl.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }
std::string s8(const wxString& s) { return s.utf8_string(); }

std::string trimmed(const wxTextCtrl* t) {
    wxString v = t->GetValue();
    v.Trim(true).Trim(false);
    return s8(v);
}

// Shows `check`'s verdict under the form and enables OK only when it's fine.
void showVerdict(wxDialog* dlg, wxStaticText* preview, const InventoryCheck& c, bool empty) {
    if (empty) {
        preview->SetLabel("");
    } else if (!c.error.empty()) {
        preview->SetForegroundColour(wxColour(205, 40, 40));
        preview->SetLabel(u(c.error));
    } else {
        preview->SetForegroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT));
        preview->SetLabel(u(c.where));
    }
    preview->Wrap(dlg->FromDIP(460));
    if (wxWindow* ok = dlg->FindWindow(wxID_OK)) ok->Enable(!empty && c.error.empty());
    dlg->Layout();
    dlg->Fit();
}

wxChoice* groupChoice(wxWindow* parent, const wxString& none, const std::vector<std::string>& groups,
                      const std::string& selected) {
    auto* c = new wxChoice(parent, wxID_ANY);
    c->Append(none);
    for (const auto& g : groups) c->Append(u(g));
    const auto it = std::find(groups.begin(), groups.end(), selected);
    c->SetSelection(it == groups.end() ? 0 : static_cast<int>(it - groups.begin()) + 1);
    return c;
}

std::string chosenGroup(const wxChoice* c, const std::vector<std::string>& groups) {
    const int sel = c->GetSelection();
    return sel <= 0 ? std::string() : groups[static_cast<std::size_t>(sel - 1)];
}

wxSizer* buttons(wxDialog* dlg, const wxString& okLabel) {
    auto* b = new wxStdDialogButtonSizer;
    auto* ok = new wxButton(dlg, wxID_OK, okLabel);
    ok->SetDefault();
    b->AddButton(ok);
    b->AddButton(new wxButton(dlg, wxID_CANCEL));
    b->Realize();
    return b;
}

}  // namespace

// ---------------------------------------------------------------- group

AddGroupDialog::AddGroupDialog(wxWindow* parent, const std::vector<std::string>& groups,
                               const std::string& parentGroup, Check check)
    : wxDialog(parent, wxID_ANY, "Add Group"), groups_(groups), check_(std::move(check)) {
    auto* grid = new wxFlexGridSizer(2, FromDIP(wxSize(10, 8)));
    grid->AddGrowableCol(1);
    grid->Add(new wxStaticText(this, wxID_ANY, "&Name:"), 0, wxALIGN_CENTER_VERTICAL);
    name_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(300, -1)));
    name_->SetHint("e.g. webservers");
    grid->Add(name_, 1, wxEXPAND);
    grid->Add(new wxStaticText(this, wxID_ANY, "&Inside:"), 0, wxALIGN_CENTER_VERTICAL);
    std::vector<std::string> parents;
    for (const auto& g : groups_)
        if (g != "ungrouped") parents.push_back(g);
    groups_ = parents;
    parent_ = groupChoice(this, "(top level)", groups_, parentGroup);
    grid->Add(parent_, 1, wxEXPAND);

    preview_ = new wxStaticText(this, wxID_ANY, "");
    auto* note = new wxStaticText(this, wxID_ANY,
                                  "Group names may contain letters, digits and underscores.");
    note->SetForegroundColour(wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(grid, 0, wxEXPAND | wxALL, 12);
    sizer->Add(note, 0, wxLEFT | wxRIGHT, 12);
    sizer->Add(preview_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons(this, "&Add Group"), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizerAndFit(sizer);

    name_->Bind(wxEVT_TEXT, [this](wxCommandEvent&) { validate(); });
    parent_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { validate(); });
    validate();
    name_->SetFocus();
    CentreOnParent();
}

std::string AddGroupDialog::name() const { return trimmed(name_); }
std::string AddGroupDialog::parentGroup() const { return chosenGroup(parent_, groups_); }

void AddGroupDialog::validate() {
    const std::string n = name();
    showVerdict(this, preview_, n.empty() ? InventoryCheck{} : check_(n, parentGroup()), n.empty());
}

// ---------------------------------------------------------------- host

AddHostDialog::AddHostDialog(wxWindow* parent, const std::vector<std::string>& groups, const std::string& group,
                             Check check)
    : wxDialog(parent, wxID_ANY, "Add Host"), groups_(groups), check_(std::move(check)) {
    auto* grid = new wxFlexGridSizer(2, FromDIP(wxSize(10, 8)));
    grid->AddGrowableCol(1);
    auto row = [&](const wxString& label, wxWindow* w) {
        grid->Add(new wxStaticText(this, wxID_ANY, label), 0, wxALIGN_CENTER_VERTICAL);
        grid->Add(w, 1, wxEXPAND);
    };
    name_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(340, -1)));
    name_->SetHint("e.g. web3.example.com, or web[01:04] for several");
    row("&Host name:", name_);
    std::vector<std::string> members;
    for (const auto& g : groups_)
        if (g != "ungrouped") members.push_back(g);
    groups_ = members;
    group_ = groupChoice(this, "(no group)", groups_, group);
    row("&Group:", group_);
    address_ = new wxTextCtrl(this, wxID_ANY);
    address_->SetHint("if different from the host name");
    row("&Address (ansible_host):", address_);
    user_ = new wxTextCtrl(this, wxID_ANY);
    user_->SetHint("optional");
    row("&User (ansible_user):", user_);
    port_ = new wxTextCtrl(this, wxID_ANY);
    port_->SetHint("optional");
    row("&Port (ansible_port):", port_);
    extra_ = new wxTextCtrl(this, wxID_ANY);
    extra_->SetHint("key=value ...");
    row("&Other variables:", extra_);

    preview_ = new wxStaticText(this, wxID_ANY, "");
    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(grid, 0, wxEXPAND | wxALL, 12);
    sizer->Add(preview_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    sizer->Add(buttons(this, "&Add Host"), 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizerAndFit(sizer);

    for (wxTextCtrl* t : {name_, address_, user_, port_, extra_})
        t->Bind(wxEVT_TEXT, [this](wxCommandEvent&) { validate(); });
    group_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { validate(); });
    validate();
    name_->SetFocus();
    CentreOnParent();
}

std::string AddHostDialog::name() const { return trimmed(name_); }
std::string AddHostDialog::group() const { return chosenGroup(group_, groups_); }

VarMap AddHostDialog::vars(std::string* error) const {
    VarMap v;
    if (auto a = trimmed(address_); !a.empty()) v["ansible_host"] = a;
    if (auto a = trimmed(user_); !a.empty()) v["ansible_user"] = a;
    if (auto a = trimmed(port_); !a.empty()) {
        if (!std::all_of(a.begin(), a.end(), ::isdigit) || a.size() > 5 || std::stoi(a) < 1 || std::stoi(a) > 65535) {
            if (error) *error = "the port must be a number from 1 to 65535";
        }
        v["ansible_port"] = a;
    }
    for (const auto& token : splitArgs(trimmed(extra_))) {
        const auto eq = token.find('=');
        if (eq == std::string::npos || eq == 0) {
            if (error && error->empty()) *error = "'" + token + "' is not key=value";
            continue;
        }
        v[token.substr(0, eq)] = token.substr(eq + 1);
    }
    return v;
}

void AddHostDialog::validate() {
    const std::string n = name();
    std::string error;
    const VarMap v = vars(&error);
    InventoryCheck c;
    if (!n.empty()) c = error.empty() ? check_(n, group(), v) : InventoryCheck{error, {}};
    showVerdict(this, preview_, c, n.empty());
}

}  // namespace magshell
