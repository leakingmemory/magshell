// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "ContainersDialog.h"

#include <wx/button.h>
#include <wx/checkbox.h>
#include <wx/listctrl.h>
#include <wx/settings.h>
#include <wx/sizer.h>
#include <wx/stattext.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColHost, ColRuntime, ColName, ColImage, ColStatus, ColPorts, ColGroup, ColCommand, ColId };

}  // namespace

ContainersDialog::ContainersDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "Containers: " + what, wxDefaultPosition, wxSize(1250, 600),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    stopped_ = new wxCheckBox(this, wxID_ANY, "Show s&topped containers");
    top->Add(stopped_, 0, wxALIGN_CENTER_VERTICAL);
    status_ = new wxStaticText(this, wxID_ANY, "");
    top->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 16);

    list_ = new wxListView(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT | wxLC_SINGLE_SEL);
    list_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(120));
    list_->AppendColumn("Runtime", wxLIST_FORMAT_LEFT, FromDIP(70));
    list_->AppendColumn("Name", wxLIST_FORMAT_LEFT, FromDIP(170));
    list_->AppendColumn("Image", wxLIST_FORMAT_LEFT, FromDIP(220));
    list_->AppendColumn("Status", wxLIST_FORMAT_LEFT, FromDIP(150));
    list_->AppendColumn("Ports", wxLIST_FORMAT_LEFT, FromDIP(180));
    list_->AppendColumn("Project / pod", wxLIST_FORMAT_LEFT, FromDIP(100));
    list_->AppendColumn("Command", wxLIST_FORMAT_LEFT, FromDIP(200));
    list_->AppendColumn("ID", wxLIST_FORMAT_LEFT, FromDIP(110));

    detail_ = new wxStaticText(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxST_NO_AUTORESIZE);
    detail_->SetMinSize(FromDIP(wxSize(-1, 36)));

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    shell_ = new wxButton(this, wxID_ANY, "Open &Shell");
    shell_->SetToolTip("A shell inside the container (bash if it has one, else sh), in a new tab");
    logs_ = new wxButton(this, wxID_ANY, "Follow &Logs");
    logs_->SetToolTip("The container's last 500 log lines and what follows, in a new tab");
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    buttons->Add(shell_, 0, wxRIGHT, 6);
    buttons->Add(logs_, 0, wxRIGHT, 6);
    buttons->Add(refresh);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CLOSE, "Close"));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(top, 0, wxEXPAND | wxALL, 12);
    sizer->Add(list_, 1, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(detail_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizer(sizer);
    SetEscapeId(wxID_CLOSE);
    CentreOnParent();

    auto shell = [this] {
        if (const Row* r = selected(); r && r->container && r->container->running() && onShell)
            onShell(r->host, *r->container);
    };
    stopped_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent&) { rebuild(); });
    list_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent&) { updateButtons(); });
    list_->Bind(wxEVT_LIST_ITEM_DESELECTED, [this](wxListEvent&) { updateButtons(); });
    list_->Bind(wxEVT_LIST_ITEM_ACTIVATED, [shell](wxListEvent&) { shell(); });
    shell_->Bind(wxEVT_BUTTON, [shell](wxCommandEvent&) { shell(); });
    logs_->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        if (const Row* r = selected(); r && r->container && onLogs) onLogs(r->host, *r->container);
    });
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });
    rebuild();
}

void ContainersDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void ContainersDialog::setResult(const std::string& host, HostResult result) {
    results_[host] = std::move(result);
    rebuild();
}

const ContainersDialog::Row* ContainersDialog::selected() const {
    const long sel = list_->GetFirstSelected();
    return sel >= 0 && static_cast<std::size_t>(sel) < shown_.size() ? &shown_[static_cast<std::size_t>(sel)]
                                                                      : nullptr;
}

void ContainersDialog::rebuild() {
    // Keep the selection across refreshes: the same container on the same host.
    std::string keepHost, keepId;
    if (const Row* r = selected(); r && r->container) keepHost = r->host, keepId = r->container->id;

    shown_.clear();
    std::size_t running = 0, stopped = 0, reading = 0, failed = 0;
    for (const auto& host : hosts_) {
        const auto& r = results_.at(host);
        if (!r) {
            shown_.push_back({host, nullptr, "reading..."});
            ++reading;
            continue;
        }
        if (!r->error.empty()) {
            shown_.push_back({host, nullptr, r->error});
            ++failed;
            continue;
        }
        if (r->containers.runtimes.empty()) shown_.push_back({host, nullptr, "neither docker nor podman is installed"});
        for (const auto& rt : r->containers.runtimes) {
            if (!rt.error.empty()) {
                shown_.push_back({host, nullptr, rt.name + ": " + rt.error});
                ++failed;
            }
            for (const auto& c : rt.containers) {
                if (c.running()) ++running;
                else ++stopped;
                if (c.running() || stopped_->GetValue()) shown_.push_back({host, &c, {}});
            }
        }
    }

    list_->Freeze();
    list_->DeleteAllItems();
    long select = -1;
    for (std::size_t i = 0; i < shown_.size(); ++i) {
        const Row& row = shown_[i];
        const long item = list_->InsertItem(static_cast<long>(i), u(row.host));
        if (!row.container) {
            list_->SetItem(item, ColStatus, u(row.note));
            list_->SetItemTextColour(item, row.note == "reading..." || row.note.find("installed") != std::string::npos
                                               ? wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT)
                                               : wxColour(205, 40, 40));
            continue;
        }
        const ContainerInfo& c = *row.container;
        list_->SetItem(item, ColRuntime, u(c.runtime));
        list_->SetItem(item, ColName, u(c.name));
        list_->SetItem(item, ColImage, u(c.image));
        list_->SetItem(item, ColStatus, u(c.status.empty() ? c.state : c.status));
        list_->SetItem(item, ColPorts, u(c.ports));
        list_->SetItem(item, ColGroup, u(!c.pod.empty() ? "pod " + c.pod : c.project));
        list_->SetItem(item, ColCommand, u(c.command));
        list_->SetItem(item, ColId, u(c.id));
        if (!c.running()) list_->SetItemTextColour(item, wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
        if (row.host == keepHost && c.id == keepId) select = item;
    }
    list_->Thaw();
    if (select >= 0) list_->Select(select);

    wxString status = wxString::Format("%zu running", running);
    if (stopped) status += wxString::Format(", %zu stopped%s", stopped, stopped_->GetValue() ? "" : " (not shown)");
    if (reading) status += wxString::Format(", %zu host%s reading", reading, reading == 1 ? "" : "s");
    if (failed) status += wxString::Format(", %zu failed", failed);
    status_->SetLabel(status);
    updateButtons();
}

void ContainersDialog::updateButtons() {
    const Row* r = selected();
    shell_->Enable(r && r->container && r->container->running());
    logs_->Enable(r && r->container);
    std::string text;
    if (r && r->container) {
        const ContainerInfo& c = *r->container;
        text = c.name + " on " + r->host + " (" + c.runtime + " " + c.id + "): " + c.image;
        if (!c.command.empty()) text += ", running " + c.command;
        if (!c.ports.empty()) text += "\nports " + c.ports;
        if (!c.created.empty()) text += (c.ports.empty() ? "\n" : "; ") + std::string("created ") + c.created;
        if (!c.running()) text += "; not running, so no shell (its logs can still be followed)";
    } else if (r) {
        text = r->host + ": " + r->note;
    } else {
        text = "Containers belong to the account magshell is connected as: podman's are per user, and docker "
               "needs root or the docker group. Connect as superuser to see root's.";
    }
    detail_->SetLabel(u(text));
    detail_->SetForegroundColour(r ? wxNullColour : wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
    detail_->Wrap(list_->GetSize().x > 0 ? list_->GetSize().x : FromDIP(1200));
}

}  // namespace magshell
