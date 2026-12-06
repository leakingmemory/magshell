// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "GlusterDialog.h"

#include <sstream>

#include <wx/button.h>
#include <wx/clipbrd.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/msgdlg.h>
#include <wx/textdlg.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColName, ColKind, ColHost, ColState, ColSize, ColUsed, ColUsage, ColDetail };

struct ItemData : wxClientData {
    ItemData(const GlusterNode* n, const GlusterNode* s) : node(n), section(s) {}
    const GlusterNode* node;
    const GlusterNode* section;  // the volume (or servers) it is under
};

const char* mark(StorageSeverity s) {
    return s == StorageSeverity::Fail ? "✗ " : s == StorageSeverity::Warn ? "! " : "";
}

std::string bar(const GlusterNode& n) {
    StorageNode s;
    s.used = n.used;
    s.avail = n.avail;
    return usageBar(s);
}

std::size_t problems(const GlusterNode& n) {
    std::size_t count = 0;
    bool own = n.severity != StorageSeverity::Ok;
    for (const auto& c : n.children) {
        if (c.severity >= n.severity) own = false;
        count += problems(c);
    }
    return count + own;
}

}  // namespace

GlusterDialog::GlusterDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "GlusterFS: " + what, wxDefaultPosition, wxSize(1300, 640),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    status_ = new wxStaticText(this, wxID_ANY, "");
    tree_ = new wxTreeListCtrl(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxTL_SINGLE);
    tree_->AppendColumn("Name", FromDIP(280));
    tree_->AppendColumn("Kind", FromDIP(150));
    tree_->AppendColumn("Inventory host", FromDIP(140));
    tree_->AppendColumn("State", FromDIP(220));
    tree_->AppendColumn("Size", FromDIP(80), wxALIGN_RIGHT);
    tree_->AppendColumn("Used", FromDIP(80), wxALIGN_RIGHT);
    tree_->AppendColumn("Usage", FromDIP(140));
    tree_->AppendColumn("Details", FromDIP(420));

    detail_ = new wxStaticText(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxST_NO_AUTORESIZE);
    detail_->SetMinSize(FromDIP(wxSize(-1, 52)));

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    auto* copy = new wxButton(this, wxID_COPY, "&Copy Report");
    investigate_ = new wxButton(this, wxID_ANY, "&Investigate...");
    investigate_->SetToolTip("Compare the bricks' copies of the selected entry (or a path you give) in depth");
    buttons->Add(investigate_, 0, wxRIGHT, 6);
    buttons->Add(refresh, 0, wxRIGHT, 6);
    buttons->Add(copy);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CLOSE, "Close"));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(status_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(tree_, 1, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(detail_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizer(sizer);
    SetEscapeId(wxID_CLOSE);
    CentreOnParent();

    tree_->Bind(wxEVT_TREELIST_SELECTION_CHANGED, [this](wxTreeListEvent&) {
        showDetail();
        updateButtons();
    });
    tree_->Bind(wxEVT_TREELIST_ITEM_ACTIVATED, [this](wxTreeListEvent&) { investigate(); });
    investigate_->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { investigate(); });
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        if (wxTheClipboard->Open()) {
            wxTheClipboard->SetData(new wxTextDataObject(u(report())));
            wxTheClipboard->Close();
        }
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });
    rebuild();
}

void GlusterDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void GlusterDialog::setResult(const std::string& host, HostResult result) {
    results_[host] = std::move(result);
    rebuild();
}

void GlusterDialog::rebuild() {
    // The whole view again: one more host can move bricks and clients around.
    std::vector<std::pair<std::string, nlohmann::json>> ok;
    std::size_t reading = 0;
    std::vector<std::string> failed;
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        if (!r) ++reading;
        else if (!r->error.empty()) failed.push_back(host + ": " + r->error);
        else ok.emplace_back(host, r->result);
    }
    try {
        report_ = buildGlusterReport(ok);
    } catch (const std::exception& e) {
        // A reply of an unexpected shape: say so rather than take the program down.
        report_ = GlusterReport{};
        report_.notes.push_back(std::string("couldn't put the replies together: ") + e.what());
    }

    tree_->Freeze();
    tree_->DeleteAllItems();
    for (const auto& s : report_.sections) addNode(tree_->GetRootItem(), s, &s);
    tree_->Thaw();

    std::size_t volumes = 0, count = 0;
    for (const auto& s : report_.sections) {
        volumes += s.name != "servers";
        count += problems(s);
    }
    wxString status = wxString::Format("%zu volume%s; %zu of %zu hosts take part", volumes, volumes == 1 ? "" : "s",
                                       report_.involved, ok.size());
    if (count) status += wxString::Format("; %zu problem%s", count, count == 1 ? "" : "s");
    if (reading) status += wxString::Format("; reading %zu more host%s", reading, reading == 1 ? "" : "s");
    if (!failed.empty()) status += wxString::Format("; %zu host%s failed", failed.size(), failed.size() == 1 ? "" : "s");
    for (const auto& n : report_.notes) status += "\n" + u(n);
    for (const auto& f : failed) status += "\n" + u(f);
    status_->SetLabel(status);
    status_->SetForegroundColour(count ? wxColour(205, 40, 40) : wxNullColour);
    Layout();
    showDetail();
    updateButtons();
}

void GlusterDialog::updateButtons() {
    const wxTreeListItem sel = tree_->GetSelection();
    const auto* data = sel.IsOk() ? dynamic_cast<ItemData*>(tree_->GetItemData(sel)) : nullptr;
    investigate_->Enable(data && data->section && !data->section->volume.empty());
}

void GlusterDialog::investigate() {
    const wxTreeListItem sel = tree_->GetSelection();
    const auto* data = sel.IsOk() ? dynamic_cast<ItemData*>(tree_->GetItemData(sel)) : nullptr;
    if (!data || !data->section || data->section->volume.empty() || !onInvestigate) return;
    const GlusterNode& volume = *data->section;
    std::string path = data->node->entry;
    if (path.empty()) {
        wxTextEntryDialog ask(this, u("Path inside volume " + volume.volume + " to compare on its bricks:"),
                              "Investigate", "/");
        if (ask.ShowModal() != wxID_OK) return;
        path = ask.GetValue().Trim().Trim(false).utf8_string();
        if (path.empty()) return;
        if (path[0] != '/') path = "/" + path;
    }
    // The hosts with its bricks, and the bricks in the volume's order when known.
    std::vector<std::string> hosts, order;
    std::vector<ClientMount> mounts;
    for (const auto& c : volume.children) {
        if (c.name == "clients")
            for (const auto& m : c.children)
                if (!m.target.empty() && m.state == "mounted") mounts.push_back({m.name, m.target});
        if (c.name == "bricks")
            for (const auto& b : c.children) {
                if (volume.bricksInOrder) order.push_back(b.name);
                if (!b.host.empty() && std::find(hosts.begin(), hosts.end(), b.host) == hosts.end())
                    hosts.push_back(b.host);
            }
    }
    if (hosts.empty()) {
        wxMessageBox(u("None of " + volume.volume + "'s bricks is on a host in this selection."), "Investigate",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }
    onInvestigate(volume.volume, path, hosts, order, mounts);
}

void GlusterDialog::addNode(wxTreeListItem parent, const GlusterNode& n, const GlusterNode* section) {
    const wxTreeListItem item =
        tree_->AppendItem(parent, u(mark(n.severity) + n.name), -1, -1, new ItemData(&n, section));
    tree_->SetItemText(item, ColKind, u(n.kind));
    tree_->SetItemText(item, ColHost, u(n.host));
    tree_->SetItemText(item, ColState, u(n.state));
    if (n.size) tree_->SetItemText(item, ColSize, u(formatBytes(*n.size)));
    if (n.used) tree_->SetItemText(item, ColUsed, u(formatBytes(*n.used)));
    tree_->SetItemText(item, ColUsage, u(bar(n)));
    tree_->SetItemText(item, ColDetail, u(n.detail));
    for (const auto& c : n.children) addNode(item, c, section);
    if (!n.children.empty()) tree_->Expand(item);
}

void GlusterDialog::showDetail() {
    std::string text;
    const wxTreeListItem sel = tree_->GetSelection();
    const auto* data = sel.IsOk() ? dynamic_cast<ItemData*>(tree_->GetItemData(sel)) : nullptr;
    if (data && data->node) {
        const GlusterNode& n = *data->node;
        text = n.name + " (" + n.kind + ")" + (n.host.empty() ? "" : " on " + n.host) +
               (n.state.empty() ? "" : ", " + n.state);
        if (!n.detail.empty()) text += "\n" + n.detail;
    } else {
        text = "Volumes with their bricks and the clients that mount them, joined across the selected hosts by name "
               "and address. Select a group with both the servers and the clients; superuser connections to the "
               "servers add brick status, peers and heal.";
    }
    detail_->SetLabel(u(text));
    detail_->Wrap(tree_->GetSize().x > 0 ? tree_->GetSize().x : FromDIP(1200));
}

std::string GlusterDialog::report() const {
    std::ostringstream out;
    std::function<void(const GlusterNode&, int)> line = [&](const GlusterNode& n, int depth) {
        out << std::string(static_cast<std::size_t>(depth) * 2, ' ') << mark(n.severity) << n.name << " [" << n.kind
            << "]";
        if (!n.host.empty()) out << " on " << n.host;
        if (!n.state.empty()) out << " " << n.state;
        if (n.size) out << " size " << formatBytes(*n.size);
        if (n.used) out << " used " << formatBytes(*n.used);
        if (!n.detail.empty()) out << " -- " << n.detail;
        out << "\n";
        for (const auto& c : n.children) line(c, depth + 1);
    };
    for (const auto& n : report_.notes) out << "note: " << n << "\n";
    for (const auto& s : report_.sections) line(s, 0);
    return out.str();
}

}  // namespace magshell
