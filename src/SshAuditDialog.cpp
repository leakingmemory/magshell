// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "SshAuditDialog.h"

#include <sstream>

#include <wx/button.h>
#include <wx/clipbrd.h>
#include <wx/listctrl.h>
#include <wx/panel.h>
#include <wx/sizer.h>
#include <wx/splitter.h>
#include <wx/stattext.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

wxColour verdictColour(SshVerdict v) {
    switch (v) {
    case SshVerdict::Fail: return wxColour(205, 40, 40);
    case SshVerdict::Warn: return wxColour(200, 120, 0);
    default: return wxNullColour;
    }
}

std::string quantumText(const SshAuditResult& a) {
    if (a.client) return a.quantumResistant ? "yes" : "NO";
    return a.serverOffersPostQuantum ? "offered" : "NO";
}

std::string verdictText(const SshAuditResult& a) {
    std::string s = a.fails ? std::to_string(a.fails) + (a.fails == 1 ? " flaw" : " flaws") : "no known flaws";
    if (a.warnings) s += ", " + std::to_string(a.warnings) + (a.warnings == 1 ? " warning" : " warnings");
    return s;
}

std::string clientText(const SshAuditResult& a) {
    std::string s = "magshell's ssh client";
    if (a.clientVersion)
        s += " (OpenSSH " + std::to_string(a.clientVersion / 100) + "." + std::to_string(a.clientVersion % 100) + ")";
    if (!a.client) s += ": unknown, " + (a.clientError.empty() ? std::string("not reached through ssh") : a.clientError);
    return s;
}

}  // namespace

SshAuditDialog::SshAuditDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "SSH Algorithms: " + what, wxDefaultPosition, wxSize(1100, 680),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    status_ = new wxStaticText(this, wxID_ANY, "");

    auto* split = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                       wxSP_LIVE_UPDATE | wxSP_3D);
    split->SetMinimumPaneSize(FromDIP(80));
    split->SetSashGravity(0.4);

    hostList_ = new wxListView(split, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                               wxLC_REPORT | wxLC_SINGLE_SEL);
    hostList_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(170));
    hostList_->AppendColumn("Post-quantum", wxLIST_FORMAT_LEFT, FromDIP(100));
    hostList_->AppendColumn("Key exchange", wxLIST_FORMAT_LEFT, FromDIP(240));
    hostList_->AppendColumn("Cipher", wxLIST_FORMAT_LEFT, FromDIP(200));
    hostList_->AppendColumn("MAC", wxLIST_FORMAT_LEFT, FromDIP(170));
    hostList_->AppendColumn("Findings", wxLIST_FORMAT_LEFT, FromDIP(260));

    auto* lower = new wxPanel(split);
    about_ = new wxStaticText(lower, wxID_ANY, "");
    detail_ = new wxListView(lower, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT);
    detail_->AppendColumn("Category", wxLIST_FORMAT_LEFT, FromDIP(100));
    detail_->AppendColumn("Algorithm offered by the server", wxLIST_FORMAT_LEFT, FromDIP(320));
    detail_->AppendColumn("Used", wxLIST_FORMAT_LEFT, FromDIP(50));
    detail_->AppendColumn("Assessment", wxLIST_FORMAT_LEFT, FromDIP(90));
    detail_->AppendColumn("Why", wxLIST_FORMAT_LEFT, FromDIP(480));
    auto* lowerSizer = new wxBoxSizer(wxVERTICAL);
    lowerSizer->Add(about_, 0, wxEXPAND | wxTOP | wxBOTTOM, 6);
    lowerSizer->Add(detail_, 1, wxEXPAND);
    lower->SetSizer(lowerSizer);
    split->SplitHorizontally(hostList_, lower);

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* copy = new wxButton(this, wxID_COPY, "&Copy Report");
    copy->SetToolTip("Copy the findings for every host as text");
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    buttons->Add(copy);
    buttons->AddStretchSpacer();
    buttons->Add(refresh, 0, wxRIGHT, 6);
    buttons->Add(new wxButton(this, wxID_CLOSE));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(status_, 0, wxEXPAND | wxALL, 8);
    sizer->Add(split, 1, wxEXPAND | wxLEFT | wxRIGHT, 8);
    sizer->Add(buttons, 0, wxEXPAND | wxALL, 8);
    SetSizer(sizer);
    Layout();
    split->SetSashPosition(split->GetSize().y * 2 / 5);

    hostList_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent&) { showDetail(); });
    copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        if (wxTheClipboard->Open()) {
            wxTheClipboard->SetData(new wxTextDataObject(u(report())));
            wxTheClipboard->Close();
        }
    });
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });  // modeless
    SetEscapeId(wxID_CLOSE);

    rebuild();
}

void SshAuditDialog::setLoading() {
    for (auto& [host, result] : results_) result.reset();
    rebuild();
}

void SshAuditDialog::setResult(const std::string& host, HostResult result) {
    const auto it = results_.find(host);
    if (it == results_.end()) return;
    it->second = std::move(result);
    rebuild();
}

const std::string* SshAuditDialog::selectedHost() const {
    const long row = hostList_->GetFirstSelected();
    if (row < 0 || row >= static_cast<long>(hosts_.size())) return nullptr;
    return &hosts_[static_cast<std::size_t>(row)];
}

void SshAuditDialog::rebuild() {
    const long selected = hostList_->GetFirstSelected();
    hostList_->Freeze();
    hostList_->DeleteAllItems();
    std::size_t running = 0, errors = 0, pq = 0, flawed = 0;
    long row = 0;
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        hostList_->InsertItem(row, u(host));
        if (!r) {
            ++running;
            hostList_->SetItem(row, 5, "checking...");
        } else if (!r->error.empty()) {
            ++errors;
            hostList_->SetItem(row, 5, "error: " + u(r->error));
            hostList_->SetItemTextColour(row, verdictColour(SshVerdict::Fail));
        } else {
            const SshAuditResult& a = r->audit;
            pq += a.client ? a.quantumResistant : a.serverOffersPostQuantum;
            flawed += a.fails > 0;
            hostList_->SetItem(row, 1, u(quantumText(a)));
            hostList_->SetItem(row, 2, u(a.client ? a.kex : "?"));
            hostList_->SetItem(row, 3, u(a.client ? a.cipher : "?"));
            hostList_->SetItem(row, 4, u(!a.client ? "?" : a.mac.empty() && isAeadCipher(a.cipher) ? "(built into cipher)" : a.mac));
            hostList_->SetItem(row, 5, u(verdictText(a)));
            if (a.fails || (a.client ? !a.quantumResistant : !a.serverOffersPostQuantum))
                hostList_->SetItemTextColour(row, verdictColour(SshVerdict::Fail));
            else if (a.warnings)
                hostList_->SetItemTextColour(row, verdictColour(SshVerdict::Warn));
        }
        ++row;
    }
    if (selected >= 0 && selected < hostList_->GetItemCount()) hostList_->Select(selected);
    else if (hostList_->GetItemCount() > 0) hostList_->Select(0);
    hostList_->Thaw();

    const std::size_t done = hosts_.size() - running - errors;
    wxString status;
    if (running) status = wxString::Format("Checking %zu of %zu hosts...  ", running, hosts_.size());
    status += wxString::Format("%zu of %zu with a post-quantum key exchange, %zu with known flaws",
                               pq, done, flawed);
    if (errors) status += wxString::Format(", %zu could not be checked", errors);
    status_->SetLabel(status);
    showDetail();
}

void SshAuditDialog::showDetail() {
    detail_->Freeze();
    detail_->DeleteAllItems();
    wxString about;
    if (const std::string* host = selectedHost()) {
        const auto& r = results_.at(*host);
        if (!r) {
            about = "Checking " + u(*host) + "...";
        } else if (!r->error.empty()) {
            about = u(*host) + ": " + u(r->error);
        } else {
            const SshAuditResult& a = r->audit;
            about = u(*host + ": " + a.banner + " at " + a.endpoint + "\n" + a.summary() + ".  Strict key exchange: " +
                      (a.serverStrictKex ? "yes" : "no") + ".  Negotiated with " + clientText(a) + ".");
            long row = 0;
            for (const auto& f : a.findings) {
                detail_->InsertItem(row, toString(f.category));
                detail_->SetItem(row, 1, u(f.algorithm));
                detail_->SetItem(row, 2, f.negotiated ? "used" : "");
                detail_->SetItem(row, 3, toString(f.verdict.verdict));
                std::string why = f.verdict.note;
                if (f.verdict.postQuantum && f.category == SshCategory::Kex && why.empty()) why = "post-quantum";
                detail_->SetItem(row, 4, u(why));
                if (const wxColour c = verdictColour(f.verdict.verdict); c.IsOk())
                    detail_->SetItemTextColour(row, c);
                ++row;
            }
        }
    }
    about_->SetLabel(about);
    detail_->Thaw();
    about_->GetParent()->Layout();
}

std::string SshAuditDialog::report() const {
    std::ostringstream out;
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        out << host << ": ";
        if (!r) {
            out << "still checking\n\n";
            continue;
        }
        if (!r->error.empty()) {
            out << "could not check: " << r->error << "\n\n";
            continue;
        }
        const SshAuditResult& a = r->audit;
        out << a.summary() << "\n";
        out << "  server: " << a.banner << " at " << a.endpoint
            << (a.serverStrictKex ? ", strict key exchange" : ", no strict key exchange") << "\n";
        if (a.client)
            out << "  negotiated: " << a.kex << ", " << a.hostKey << ", " << a.cipher
                << (a.mac.empty() ? "" : ", " + a.mac) << "\n";
        out << "  client: " << clientText(a) << "\n";
        for (const auto& f : a.findings) {
            if (f.verdict.verdict == SshVerdict::Good || f.verdict.verdict == SshVerdict::Info) continue;
            out << "  " << toString(f.verdict.verdict) << ": " << toString(f.category) << " " << f.algorithm;
            if (!f.verdict.note.empty()) out << " - " << f.verdict.note;
            out << "\n";
        }
        out << "\n";
    }
    return out.str();
}

}  // namespace magshell
