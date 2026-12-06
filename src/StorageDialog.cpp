// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "StorageDialog.h"

#include <sstream>

#include <wx/button.h>
#include <wx/checkbox.h>
#include <wx/clipbrd.h>
#include <wx/sizer.h>
#include <wx/stattext.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColName, ColType, ColSize, ColUsed, ColFree, ColUsage, ColMount, ColDetail };

// What a tree item shows: a node of a host's report, or the host itself.
struct ItemData : wxClientData {
    ItemData(std::string h, const StorageNode* n) : host(std::move(h)), node(n) {}
    std::string host;
    const StorageNode* node;  // null: the host's own line
};

std::string bytes(const std::optional<std::uint64_t>& v) { return v ? formatBytes(*v) : ""; }

bool hasProblem(const StorageNode& n) { return worstSeverity(n) != StorageSeverity::Ok; }

const char* mark(StorageSeverity s) {
    return s == StorageSeverity::Fail ? "✗ " : s == StorageSeverity::Warn ? "! " : "";
}

}  // namespace

StorageDialog::StorageDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "Storage: " + what, wxDefaultPosition, wxSize(1300, 720),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    problemsOnly_ = new wxCheckBox(this, wxID_ANY, "Only &problems");
    problemsOnly_->SetToolTip("Show only what is nearly full or unhealthy, and what holds it");
    top->Add(problemsOnly_, 0, wxALIGN_CENTER_VERTICAL);
    status_ = new wxStaticText(this, wxID_ANY, "");
    top->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 16);

    tree_ = new wxTreeListCtrl(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxTL_SINGLE);
    tree_->AppendColumn("Name", FromDIP(260));
    tree_->AppendColumn("Type", FromDIP(170));
    tree_->AppendColumn("Size", FromDIP(80), wxALIGN_RIGHT);
    tree_->AppendColumn("Used", FromDIP(80), wxALIGN_RIGHT);
    tree_->AppendColumn("Free", FromDIP(80), wxALIGN_RIGHT);
    tree_->AppendColumn("Usage", FromDIP(140));
    tree_->AppendColumn("Mounted at", FromDIP(160));
    tree_->AppendColumn("Details", FromDIP(420));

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

    problemsOnly_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent&) { rebuild(); });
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

void StorageDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void StorageDialog::setResult(const std::string& host, HostResult result) {
    results_[host] = std::move(result);
    // Only this host's part, so what the user expanded or collapsed elsewhere stays.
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

void StorageDialog::rebuild() {
    tree_->Freeze();
    tree_->DeleteAllItems();
    hostItems_.clear();
    for (const auto& host : hosts_) {
        const wxTreeListItem item = tree_->AppendItem(tree_->GetRootItem(), u(host), -1, -1,
                                                      new ItemData(host, nullptr));
        hostItems_[host] = item;
        fillHost(host, item);
    }
    tree_->Thaw();
    updateStatus();
    showDetail();
}

void StorageDialog::fillHost(const std::string& host, wxTreeListItem item) {
    const auto& r = results_.at(host);
    tree_->SetItemText(item, ColType, "");
    tree_->SetItemText(item, ColDetail, "");
    if (!r) {
        tree_->SetItemText(item, ColDetail, "reading...");
        return;
    }
    if (!r->error.empty()) {
        tree_->SetItemText(item, ColDetail, u("✗ " + r->error));
        return;
    }
    tree_->SetItemText(item, ColType, u(r->system));
    std::string notes;
    for (const auto& n : r->report.notes) notes += (notes.empty() ? "" : "; ") + n;
    tree_->SetItemText(item, ColDetail, u(notes));
    for (const auto& section : r->report.sections)
        if (!problemsOnly_->GetValue() || hasProblem(section)) addNode(item, host, section);
    tree_->Expand(item);
}

void StorageDialog::addNode(wxTreeListItem parent, const std::string& host, const StorageNode& node) {
    const wxTreeListItem item =
        tree_->AppendItem(parent, u(mark(node.severity) + node.name), -1, -1, new ItemData(host, &node));
    tree_->SetItemText(item, ColType, u(node.type));
    tree_->SetItemText(item, ColSize, u(bytes(node.size)));
    tree_->SetItemText(item, ColUsed, u(bytes(node.used)));
    tree_->SetItemText(item, ColFree, u(bytes(node.avail)));
    tree_->SetItemText(item, ColUsage, u(usageBar(node)));
    tree_->SetItemText(item, ColMount, u(node.mount));
    tree_->SetItemText(item, ColDetail, u(node.detail));
    for (const auto& c : node.children)
        if (!problemsOnly_->GetValue() || hasProblem(c)) addNode(item, host, c);
    // Open down to what is worth seeing: problems always; ZFS devices and LVM
    // physical volumes (one level down) only when something is wrong there.
    const bool quiet = node.name == "devices" || node.name == "physical volumes";
    if (!node.children.empty() && (!quiet || hasProblem(node))) tree_->Expand(item);
}

void StorageDialog::updateStatus() {
    std::size_t reading = 0, failed = 0, problems = 0;
    StorageSeverity worst = StorageSeverity::Ok;
    for (const auto& [host, r] : results_) {
        if (!r) ++reading;
        else if (!r->error.empty()) ++failed;
        else
            for (const auto& s : r->report.sections)
                if (const StorageSeverity w = worstSeverity(s, &problems); w > worst) worst = w;
    }
    wxString status = problems == 0 ? wxString("nothing nearly full or unhealthy")
                                    : wxString::Format("%zu nearly full or unhealthy", problems);
    if (reading) status += wxString::Format(", %zu host%s reading", reading, reading == 1 ? "" : "s");
    if (failed) status += wxString::Format(", %zu host%s failed", failed, failed == 1 ? "" : "s");
    status_->SetLabel(status);
    status_->SetForegroundColour(worst == StorageSeverity::Fail   ? wxColour(205, 40, 40)
                                 : worst == StorageSeverity::Warn ? wxColour(200, 120, 0)
                                                                  : wxNullColour);
    status_->Refresh();
}

void StorageDialog::showDetail() {
    std::string text;
    const wxTreeListItem sel = tree_->GetSelection();
    const auto* data = sel.IsOk() ? dynamic_cast<ItemData*>(tree_->GetItemData(sel)) : nullptr;
    if (data && data->node) {
        const StorageNode& n = *data->node;
        text = n.name + " (" + n.type + ")";
        if (n.size) text += ": " + formatBytes(*n.size);
        if (n.used) text += ", " + formatBytes(*n.used) + " used";
        if (n.avail) text += ", " + formatBytes(*n.avail) + " free";
        if (!n.mount.empty()) text += ", mounted at " + n.mount;
        if (!n.detail.empty()) text += "\n" + n.detail;
    } else if (data) {
        const auto& r = results_.at(data->host);
        text = data->host + ": " + (!r ? "reading..." : !r->error.empty() ? r->error : r->system);
        if (r)
            for (const auto& n : r->report.notes) text += "\n" + n;
    } else {
        text = "Usage is used / (used + free), as df shows it; ✗ marks what is nearly full or unhealthy, "
               "! what is getting there. For a volume group, free is the space not yet given to a volume.";
    }
    detail_->SetLabel(u(text));
    detail_->Wrap(tree_->GetSize().x > 0 ? tree_->GetSize().x : FromDIP(1200));
}

std::string StorageDialog::report() const {
    std::ostringstream out;
    const bool problems = problemsOnly_->GetValue();
    std::function<void(const StorageNode&, int)> line = [&](const StorageNode& n, int depth) {
        out << std::string(static_cast<std::size_t>(depth) * 2, ' ') << mark(n.severity) << n.name << " ["
            << n.type << "]";
        if (n.size) out << " size " << formatBytes(*n.size);
        if (n.used) out << ", used " << formatBytes(*n.used);
        if (n.avail) out << ", free " << formatBytes(*n.avail);
        if (const auto u = n.usage()) out << " (" << static_cast<int>(*u * 100 + 0.5) << "%)";
        if (!n.mount.empty()) out << ", at " << n.mount;
        if (!n.detail.empty()) out << " -- " << n.detail;
        out << "\n";
        for (const auto& c : n.children)
            if (!problems || hasProblem(c)) line(c, depth + 1);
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
        for (const auto& s : r->report.sections)
            if (!problems || hasProblem(s)) line(s, 1);
        out << "\n";
    }
    return out.str();
}

}  // namespace magshell
