// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "BrickInspectDialog.h"

#include <wx/button.h>
#include <wx/listctrl.h>
#include <wx/msgdlg.h>
#include <wx/settings.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/textctrl.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColBrick, ColHost, ColState, ColType, ColFiles, ColDirs, ColSize, ColNewest, ColNewestFile, ColGfid,
              ColPending };

}  // namespace

BrickInspectDialog::BrickInspectDialog(wxWindow* parent, const std::string& volume, const std::string& path,
                                       std::vector<std::string> hosts, std::vector<std::string> brickOrder,
                                       std::vector<ClientMount> mounts)
    : wxDialog(parent, wxID_ANY, u("Bricks: " + volume + " " + path), wxDefaultPosition, wxSize(1300, 560),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      volume_(volume), path_(path), hosts_(std::move(hosts)), brickOrder_(std::move(brickOrder)),
      mounts_(std::move(mounts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    status_ = new wxStaticText(this, wxID_ANY, "");
    list_ = new wxListView(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT | wxLC_SINGLE_SEL);
    list_->AppendColumn("Brick", wxLIST_FORMAT_LEFT, FromDIP(240));
    list_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(120));
    list_->AppendColumn("State", wxLIST_FORMAT_LEFT, FromDIP(110));
    list_->AppendColumn("Type", wxLIST_FORMAT_LEFT, FromDIP(70));
    list_->AppendColumn("Files", wxLIST_FORMAT_RIGHT, FromDIP(70));
    list_->AppendColumn("Dirs", wxLIST_FORMAT_RIGHT, FromDIP(60));
    list_->AppendColumn("Size", wxLIST_FORMAT_RIGHT, FromDIP(140));
    list_->AppendColumn("Newest change", wxLIST_FORMAT_LEFT, FromDIP(120));
    list_->AppendColumn("Newest file", wxLIST_FORMAT_LEFT, FromDIP(220));
    list_->AppendColumn("gfid", wxLIST_FORMAT_LEFT, FromDIP(120));
    list_->AppendColumn("Pending changes", wxLIST_FORMAT_LEFT, FromDIP(200));

    findings_ = new wxTextCtrl(this, wxID_ANY, "", wxDefaultPosition, FromDIP(wxSize(-1, 130)),
                               wxTE_MULTILINE | wxTE_READONLY | wxTE_RICH2);

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    copy_ = new wxButton(this, wxID_ANY, "&Copy to a Mount...");
    copy_->SetToolTip("Copy the selected brick's version into the volume, through a client's mount, under a new name");
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    buttons->Add(copy_, 0, wxRIGHT, 6);
    buttons->Add(refresh);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CLOSE, "Close"));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(status_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(list_, 1, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(new wxStaticText(this, wxID_ANY, "What the copies say:"), 0, wxLEFT | wxRIGHT | wxTOP, 12);
    sizer->Add(findings_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizer(sizer);
    SetEscapeId(wxID_CLOSE);
    CentreOnParent();

    copy_->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { copy(); });
    auto update = [this](wxListEvent&) {
        const long sel = list_->GetFirstSelected();
        copy_->Enable(sel >= 0 && static_cast<std::size_t>(sel) < versions_.size() &&
                      versions_[static_cast<std::size_t>(sel)].exists &&
                      versions_[static_cast<std::size_t>(sel)].error.empty() && path_ != "/" && onCopy);
    };
    list_->Bind(wxEVT_LIST_ITEM_SELECTED, update);
    list_->Bind(wxEVT_LIST_ITEM_DESELECTED, update);
    copy_->Disable();
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });
    rebuild();
}

void BrickInspectDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void BrickInspectDialog::setResult(const std::string& host, const std::string& error, const nlohmann::json& result) {
    results_[host] = std::make_pair(error, result);
    rebuild();
}

void BrickInspectDialog::copy() {
    const long sel = list_->GetFirstSelected();
    if (sel < 0 || static_cast<std::size_t>(sel) >= versions_.size() || !onCopy) return;
    if (mounts_.empty()) {
        wxMessageBox(u("No host in this selection mounts " + volume_ + ": select a group with a client too."),
                     "Copy to a Mount", wxOK | wxICON_INFORMATION, this);
        return;
    }
    const BrickVersion& v = versions_[static_cast<std::size_t>(sel)];
    BrickCopyPlan plan;
    plan.volume = volume_;
    plan.entry = path_;
    plan.sourceHost = v.inventory;
    plan.sourceName = v.name();
    plan.brick = v.brick;
    plan.expectedBytes = v.bytes;
    plan.expectedFiles = v.files;
    BrickCopySetupDialog setup(this, plan, mounts_);
    if (setup.ShowModal() != wxID_OK) return;
    onCopy(setup.plan());
}

void BrickInspectDialog::rebuild() {
    std::vector<BrickVersion> versions;
    std::vector<std::string> waiting, failed;
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        if (!r) waiting.push_back(host);
        else if (!r->first.empty()) failed.push_back(host + ": " + r->first);
        else
            try {
                for (auto& v : parseBrickVersions(host, r->second)) versions.push_back(std::move(v));
            } catch (const std::exception& e) {
                failed.push_back(host + ": unexpected reply: " + e.what());
            }
    }
    // In the volume's order when it is known.
    if (!brickOrder_.empty())
        std::stable_sort(versions.begin(), versions.end(), [this](const BrickVersion& a, const BrickVersion& b) {
            const auto ia = std::find(brickOrder_.begin(), brickOrder_.end(), a.name());
            const auto ib = std::find(brickOrder_.begin(), brickOrder_.end(), b.name());
            return ia < ib;
        });

    versions_ = versions;
    copy_->Disable();
    list_->Freeze();
    list_->DeleteAllItems();
    const auto findings = compareBrickVersions(versions, brickOrder_);
    for (std::size_t i = 0; i < versions.size(); ++i) {
        const BrickVersion& v = versions[i];
        const long item = list_->InsertItem(static_cast<long>(i), u(v.name()));
        list_->SetItem(item, ColHost, u(v.inventory));
        std::string state = !v.error.empty() ? v.error : !v.exists ? "missing" : v.running ? "brick running"
                                                                                          : "brick not running";
        if (!v.incomplete.empty()) state += " (" + v.incomplete + ")";
        list_->SetItem(item, ColState, u(state));
        if (v.exists) {
            list_->SetItem(item, ColType, u(v.type));
            list_->SetItem(item, ColFiles, wxString::Format("%llu", static_cast<unsigned long long>(v.files)));
            list_->SetItem(item, ColDirs, wxString::Format("%llu", static_cast<unsigned long long>(v.dirs)));
            list_->SetItem(item, ColSize, u(formatBytes(v.bytes) + " (" + std::to_string(v.bytes) + ")"));
            list_->SetItem(item, ColNewest, u(localTimeText(v.newest)));
            list_->SetItem(item, ColNewestFile, u(v.newestPath.empty() ? "(the entry itself)" : v.newestPath));
            list_->SetItem(item, ColGfid, u(v.gfid.empty() ? (v.root ? "-" : "needs superuser") : v.gfid));
            std::string pending;
            for (const auto& [client, c] : v.afr)
                if (c.size() == 3 && (c[0] || c[1] || c[2]))
                    pending += (pending.empty() ? "" : "; ") + client + ": " + std::to_string(c[0]) + "/" +
                               std::to_string(c[1]) + "/" + std::to_string(c[2]);
            list_->SetItem(item, ColPending, u(!v.root ? "needs superuser" : pending.empty() ? "none" : pending));
        }
        if (!v.exists || !v.error.empty()) list_->SetItemTextColour(item, wxColour(205, 40, 40));
    }
    list_->Thaw();

    findings_->Clear();
    for (const auto& f : findings) {
        const wxColour c = f.severity == StorageSeverity::Fail   ? wxColour(205, 40, 40)
                           : f.severity == StorageSeverity::Warn ? wxColour(200, 120, 0)
                                                                 : wxSystemSettings::GetColour(wxSYS_COLOUR_WINDOWTEXT);
        findings_->SetDefaultStyle(wxTextAttr(c));
        findings_->AppendText(u((f.severity == StorageSeverity::Fail   ? "✗ "
                                 : f.severity == StorageSeverity::Warn ? "! "
                                                                       : "• ") +
                                f.text + "\n"));
    }
    for (const auto& e : failed) {
        findings_->SetDefaultStyle(wxTextAttr(wxColour(205, 40, 40)));
        findings_->AppendText(u("✗ " + e + "\n"));
    }
    findings_->ShowPosition(0);

    wxString status = u("\"" + path_ + "\" in volume " + volume_ + " on each brick, walked through in depth");
    if (!waiting.empty()) {
        std::string w;
        for (const auto& h : waiting) w += (w.empty() ? "" : ", ") + h;
        status += u("; waiting for " + w + " (large directories take a while)");
    }
    status += u("\nPending changes: data/metadata/entry operations a brick has and the named one hasn't got "
                "(trusted.afr)" + std::string(brickOrder_.empty() ? "; client-N is the volume's Nth brick" : ""));
    status_->SetLabel(status);
    Layout();
}

}  // namespace magshell
