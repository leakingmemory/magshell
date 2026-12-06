// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "NetworkDialog.h"

#include <sstream>

#include <wx/button.h>
#include <wx/checkbox.h>
#include <wx/clipbrd.h>
#include <wx/sizer.h>
#include <wx/stattext.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColName, ColKind, ColState, ColAddresses, ColMac, ColMtu, ColDetail };

struct ItemData : wxClientData {
    ItemData(std::string h, const NetNode* n) : host(std::move(h)), node(n) {}
    std::string host;
    const NetNode* node;
};

const char* mark(NetSeverity s) { return s == NetSeverity::Fail ? "✗ " : s == NetSeverity::Warn ? "! " : ""; }

std::string joined(const std::vector<std::string>& v, const char* sep) {
    std::string out;
    for (const auto& s : v) out += (out.empty() ? "" : sep) + s;
    return out;
}

void count(const NetNode& n, std::size_t& interfaces, std::size_t& publicAddrs, std::size_t& problems) {
    if (!n.kind.empty() && n.kind != "peer") ++interfaces;
    for (const auto& a : n.addresses) publicAddrs += a.find("(public)") != std::string::npos;
    bool own = n.severity != NetSeverity::Ok;
    for (const auto& c : n.children) {
        if (c.severity >= n.severity) own = false;
        count(c, interfaces, publicAddrs, problems);
    }
    problems += own;
}

}  // namespace

NetworkDialog::NetworkDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "Network: " + what, wxDefaultPosition, wxSize(1300, 720),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    virtualPorts_ = new wxCheckBox(this, wxID_ANY, "Show &container and VM ports");
    virtualPorts_->SetToolTip("veth, tap, vnet and epair interfaces on bridges");
    top->Add(virtualPorts_, 0, wxALIGN_CENTER_VERTICAL);
    status_ = new wxStaticText(this, wxID_ANY, "");
    top->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 16);

    tree_ = new wxTreeListCtrl(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxTL_SINGLE);
    tree_->AppendColumn("Interface", FromDIP(230));
    tree_->AppendColumn("Kind", FromDIP(150));
    tree_->AppendColumn("State", FromDIP(110));
    tree_->AppendColumn("Addresses", FromDIP(330));
    tree_->AppendColumn("MAC", FromDIP(130));
    tree_->AppendColumn("MTU", FromDIP(60), wxALIGN_RIGHT);
    tree_->AppendColumn("Details", FromDIP(380));

    detail_ = new wxStaticText(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxST_NO_AUTORESIZE);
    detail_->SetMinSize(FromDIP(wxSize(-1, 52)));

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    auto* copy = new wxButton(this, wxID_COPY, "&Copy Report");
    copy->SetToolTip("Copy what is shown as text");
    buttons->Add(refresh, 0, wxRIGHT, 6);
    buttons->Add(copy);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CLOSE, "Close"));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(top, 0, wxEXPAND | wxALL, 12);
    sizer->Add(tree_, 1, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(detail_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizer(sizer);
    SetEscapeId(wxID_CLOSE);
    CentreOnParent();

    virtualPorts_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent&) { rebuild(); });
    tree_->Bind(wxEVT_TREELIST_SELECTION_CHANGED, [this](wxTreeListEvent&) { showDetail(); });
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

void NetworkDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void NetworkDialog::setResult(const std::string& host, HostResult result) {
    results_[host] = std::move(result);
    const auto it = hostItems_.find(host);
    if (it == hostItems_.end()) return rebuild();
    tree_->Freeze();
    while (true) {
        const wxTreeListItem child = tree_->GetFirstChild(it->second);
        if (!child.IsOk()) break;
        tree_->DeleteItem(child);
    }
    fillHost(host, it->second);
    tree_->Thaw();
    updateStatus();
    showDetail();
}

bool NetworkDialog::shown(const NetNode& n) const { return virtualPorts_->GetValue() || !n.virtualPort; }

void NetworkDialog::rebuild() {
    tree_->Freeze();
    tree_->DeleteAllItems();
    hostItems_.clear();
    for (const auto& host : hosts_) {
        const wxTreeListItem item =
            tree_->AppendItem(tree_->GetRootItem(), u(host), -1, -1, new ItemData(host, nullptr));
        hostItems_[host] = item;
        fillHost(host, item);
    }
    tree_->Thaw();
    updateStatus();
    showDetail();
}

void NetworkDialog::fillHost(const std::string& host, wxTreeListItem item) {
    const auto& r = results_.at(host);
    tree_->SetItemText(item, ColKind, "");
    tree_->SetItemText(item, ColDetail, "");
    if (!r) {
        tree_->SetItemText(item, ColDetail, "reading...");
        return;
    }
    if (!r->error.empty()) {
        tree_->SetItemText(item, ColDetail, u("✗ " + r->error));
        return;
    }
    tree_->SetItemText(item, ColKind, u(r->system));
    tree_->SetItemText(item, ColDetail, u(joined(r->report.notes, "; ")));
    for (const auto& s : r->report.sections) addNode(item, host, s);
    tree_->Expand(item);
}

void NetworkDialog::addNode(wxTreeListItem parent, const std::string& host, const NetNode& n) {
    const wxTreeListItem item =
        tree_->AppendItem(parent, u(mark(n.severity) + n.name), -1, -1, new ItemData(host, &n));
    tree_->SetItemText(item, ColKind, u(n.kind));
    tree_->SetItemText(item, ColState, u(n.state));
    tree_->SetItemText(item, ColAddresses, u(joined(n.addresses, ", ")));
    tree_->SetItemText(item, ColMac, u(n.mac));
    if (n.mtu) tree_->SetItemText(item, ColMtu, wxString::Format("%d", *n.mtu));
    tree_->SetItemText(item, ColDetail, u(n.detail));
    bool any = false;
    for (const auto& c : n.children)
        if (shown(c)) {
            addNode(item, host, c);
            any = true;
        }
    if (any) tree_->Expand(item);
}

void NetworkDialog::updateStatus() {
    std::size_t interfaces = 0, publicAddrs = 0, problems = 0, reading = 0, failed = 0;
    for (const auto& [host, r] : results_) {
        if (!r) ++reading;
        else if (!r->error.empty()) ++failed;
        else
            for (const auto& s : r->report.sections) count(s, interfaces, publicAddrs, problems);
    }
    wxString status = wxString::Format("%zu interfaces, %zu public address%s", interfaces, publicAddrs,
                                       publicAddrs == 1 ? "" : "es");
    if (problems) status += wxString::Format(", %zu without link or tunnel peer", problems);
    if (reading) status += wxString::Format(", %zu host%s reading", reading, reading == 1 ? "" : "s");
    if (failed) status += wxString::Format(", %zu host%s failed", failed, failed == 1 ? "" : "s");
    status_->SetLabel(status);
    status_->SetForegroundColour(problems ? wxColour(200, 120, 0) : wxNullColour);
    status_->Refresh();
}

void NetworkDialog::showDetail() {
    std::string text;
    const wxTreeListItem sel = tree_->GetSelection();
    const auto* data = sel.IsOk() ? dynamic_cast<ItemData*>(tree_->GetItemData(sel)) : nullptr;
    if (data && data->node) {
        const NetNode& n = *data->node;
        text = n.name + (n.kind.empty() ? "" : " (" + n.kind + ")") + (n.state.empty() ? "" : ", " + n.state);
        if (!n.addresses.empty()) text += "\n" + joined(n.addresses, ", ");
        if (!n.detail.empty()) text += "\n" + n.detail;
    } else if (data) {
        const auto& r = results_.at(data->host);
        text = data->host + ": " + (!r ? "reading..." : !r->error.empty() ? r->error : r->system);
        if (r)
            for (const auto& n : r->report.notes) text += "\n" + n;
    } else {
        text = "Bridges with their ports, tunnels with their far ends, and the other interfaces with bond members "
               "and VLANs. Link-local IPv6 addresses are left out; ! marks a link or tunnel peer that is down.";
    }
    detail_->SetLabel(u(text));
    detail_->Wrap(tree_->GetSize().x > 0 ? tree_->GetSize().x : FromDIP(1200));
}

std::string NetworkDialog::report() const {
    std::ostringstream out;
    std::function<void(const NetNode&, int)> line = [&](const NetNode& n, int depth) {
        out << std::string(static_cast<std::size_t>(depth) * 2, ' ') << mark(n.severity) << n.name;
        if (!n.kind.empty()) out << " [" << n.kind << "]";
        if (!n.state.empty()) out << " " << n.state;
        if (!n.addresses.empty()) out << " " << joined(n.addresses, ", ");
        if (!n.mac.empty()) out << " mac " << n.mac;
        if (n.mtu) out << " mtu " << *n.mtu;
        if (!n.detail.empty()) out << " -- " << n.detail;
        out << "\n";
        for (const auto& c : n.children)
            if (shown(c)) line(c, depth + 1);
    };
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        out << host;
        if (!r) {
            out << ": reading...\n";
            continue;
        }
        if (!r->error.empty()) {
            out << ": " << r->error << "\n";
            continue;
        }
        out << " (" << r->system << ")\n";
        for (const auto& n : r->report.notes) out << "  note: " << n << "\n";
        for (const auto& s : r->report.sections) line(s, 1);
        out << "\n";
    }
    return out.str();
}

}  // namespace magshell
