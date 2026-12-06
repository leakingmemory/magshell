// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "AgentKeysDialog.h"

#include <algorithm>

#include <wx/button.h>
#include <wx/checklst.h>
#include <wx/filedlg.h>
#include <wx/listctrl.h>
#include <wx/msgdlg.h>
#include <wx/settings.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/utils.h>

#include "AuthorizedKeys.h"
#include "KeyScan.h"

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColFile, ColKey, ColFingerprint, ColComment, ColPassphrase, ColAgent };

}  // namespace

AgentKeysDialog::AgentKeysDialog(wxWindow* parent, const std::string& sshDir, std::vector<LocalPrivateKey> keys,
                                 const std::string& scanError, std::optional<std::vector<AgentIdentity>> agentKeys,
                                 const std::string& agentError, const std::vector<std::string>& modules,
                                 const std::vector<std::string>& rememberedModules)
    : wxDialog(parent, wxID_ANY, "Add Keys to Agent", wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      agentKeys_(std::move(agentKeys)) {
    wxString where = u(sshDir);
    if (const wxString home = wxGetHomeDir(); where.StartsWith(home + "/")) where = "~" + where.Mid(home.size());
    auto* intro = new wxStaticText(this, wxID_ANY,
                                   "Private keys in " + where + ": tick the ones to load into ssh-agent; "
                                   "you'll be asked for each key's passphrase.");
    status_ = new wxStaticText(this, wxID_ANY, "");
    if (agentKeys_) {
        const std::size_t n = agentKeys_->size();
        status_->SetLabel(wxString::Format("The agent holds %zu %s.", n, n == 1 ? "key" : "keys"));
    } else {
        status_->SetLabel("Can't reach the agent: " + u(agentError));
        status_->SetForegroundColour(wxColour(205, 40, 40));
    }

    list_ = new wxListView(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(1000, 260)), wxLC_REPORT);
    list_->EnableCheckBoxes();
    list_->AppendColumn("File", wxLIST_FORMAT_LEFT, FromDIP(150));
    list_->AppendColumn("Key", wxLIST_FORMAT_LEFT, FromDIP(100));
    list_->AppendColumn("Fingerprint", wxLIST_FORMAT_LEFT, FromDIP(420));
    list_->AppendColumn("Comment", wxLIST_FORMAT_LEFT, FromDIP(150));
    list_->AppendColumn("Passphrase", wxLIST_FORMAT_LEFT, FromDIP(80));
    list_->AppendColumn("In agent", wxLIST_FORMAT_LEFT, FromDIP(80));
    keys_.reserve(keys.size());
    for (auto& k : keys) addRow(k, false);

    auto* empty = new wxStaticText(this, wxID_ANY,
                                   scanError.empty() ? wxString("No private keys found there; use Other File... to pick one.")
                                                     : "Couldn't list the keys: " + u(scanError));
    if (!scanError.empty()) empty->SetForegroundColour(wxColour(205, 40, 40));
    empty->Show(keys_.empty());

    // PKCS#11 modules: the ones used last time ticked, then the rest found on the system.
    auto* modulesIntro = new wxStaticText(this, wxID_ANY,
                                          "PKCS#11 modules (smart cards, YubiKey PIV, TPM): tick to load their keys; "
                                          "you'll be asked for each module's PIN.");
    modules_ = new wxCheckListBox(this, wxID_ANY, wxDefaultPosition, FromDIP(wxSize(1000, 110)));
    for (const auto& m : rememberedModules) addModule(m, true);
    for (const auto& m : modules) addModule(m, false);
    auto* noModules = new wxStaticText(this, wxID_ANY, "No PKCS#11 modules found; use Other Module... to pick one.");
    noModules->Show(modulePaths_.empty());

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* other = new wxButton(this, wxID_ANY, "&Other File...");
    other->SetToolTip("Choose a private key file somewhere else");
    auto* otherModule = new wxButton(this, wxID_ANY, "Other &Module...");
    otherModule->SetToolTip("Choose a PKCS#11 module somewhere else");
    add_ = new wxButton(this, wxID_OK, "&Add to Agent");
    add_->SetDefault();
    buttons->Add(other, 0, wxRIGHT, 6);
    buttons->Add(otherModule);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CANCEL), 0, wxRIGHT, 6);
    buttons->Add(add_);

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(intro, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    sizer->Add(status_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    sizer->Add(list_, 1, wxEXPAND | wxALL, 12);
    sizer->Add(empty, 0, wxLEFT | wxRIGHT | wxBOTTOM, 12);
    sizer->Add(modulesIntro, 0, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(modules_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(noModules, 0, wxLEFT | wxRIGHT | wxBOTTOM, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizerAndFit(sizer);
    intro->Wrap(list_->GetSize().x);
    modulesIntro->Wrap(list_->GetSize().x);
    Fit();
    CentreOnParent();

    list_->Bind(wxEVT_LIST_ITEM_CHECKED, [this](wxListEvent& e) {
        // Keys the agent already holds stay unticked.
        const long row = e.GetIndex();
        if (row >= 0 && row < static_cast<long>(keys_.size()) && inAgent(keys_[static_cast<std::size_t>(row)]))
            list_->CheckItem(row, false);
        updateButtons();
    });
    list_->Bind(wxEVT_LIST_ITEM_UNCHECKED, [this](wxListEvent&) { updateButtons(); });
    // Double-click (or Enter) toggles a row.
    list_->Bind(wxEVT_LIST_ITEM_ACTIVATED, [this](wxListEvent& e) {
        const long row = e.GetIndex();
        if (row < 0 || row >= static_cast<long>(keys_.size()) || inAgent(keys_[static_cast<std::size_t>(row)])) return;
        list_->CheckItem(row, !list_->IsItemChecked(row));
        updateButtons();
    });
    other->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { addOtherFile(); });
    otherModule->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { addOtherModule(); });
    modules_->Bind(wxEVT_CHECKLISTBOX, [this](wxCommandEvent&) { updateButtons(); });
    updateButtons();
}

bool AgentKeysDialog::inAgent(const LocalPrivateKey& key) const {
    if (!agentKeys_ || key.publicBlob.empty()) return false;
    return std::any_of(agentKeys_->begin(), agentKeys_->end(),
                       [&](const AgentIdentity& id) { return id.blob == key.publicBlob; });
}

void AgentKeysDialog::addRow(const LocalPrivateKey& key, bool checked) {
    const long row = static_cast<long>(keys_.size());
    keys_.push_back(key);
    list_->InsertItem(row, u(key.name));
    if (!key.publicBlob.empty()) {
        const std::string type = keyBlobType(key.publicBlob);
        std::string kind = sshKeyAlgorithm(type);
        if (const int bits = sshKeyBits(type, key.publicBlob); bits > 0) kind += " " + std::to_string(bits);
        list_->SetItem(row, ColKey, u(kind));
        list_->SetItem(row, ColFingerprint, u(sshFingerprint(key.publicBlob)));
    } else {
        list_->SetItem(row, ColKey, key.info.format == "pem" ? "PEM" : "PKCS#8");
        list_->SetItem(row, ColFingerprint, "(no .pub file to tell)");
    }
    list_->SetItem(row, ColComment, u(key.comment));
    list_->SetItem(row, ColPassphrase, key.info.encrypted ? "yes" : "none");
    const bool loaded = inAgent(key);
    list_->SetItem(row, ColAgent, loaded ? "yes" : key.publicBlob.empty() || !agentKeys_ ? "?" : "no");
    if (loaded) list_->SetItemTextColour(row, wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
    list_->CheckItem(row, checked && !loaded);
}

void AgentKeysDialog::addOtherFile() {
    wxFileDialog dlg(this, "Choose a private key", wxEmptyString, wxEmptyString, "All files (*)|*",
                     wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (dlg.ShowModal() != wxID_OK) return;
    const std::string path = dlg.GetPath().utf8_string();
    for (long i = 0; i < static_cast<long>(keys_.size()); ++i) {
        if (keys_[static_cast<std::size_t>(i)].path == path) {
            list_->CheckItem(i, true);
            list_->EnsureVisible(i);
            updateButtons();
            return;
        }
    }
    // Read by the helper: magshell itself doesn't open key files.
    std::string error;
    const auto scan = runKeysHelper({"--private-file", path}, &error);
    if (!scan || scan->privateKeys.empty()) {
        wxMessageBox(u(error.empty() ? dlg.GetFilename().utf8_string() + " is not a private key" : error),
                     "Add Keys to Agent", wxOK | wxICON_WARNING, this);
        return;
    }
    const LocalPrivateKey& k = scan->privateKeys.front();
    addRow(k, true);
    list_->EnsureVisible(static_cast<long>(keys_.size()) - 1);
    updateButtons();
}

void AgentKeysDialog::addModule(const std::string& path, bool checked) {
    const auto it = std::find(modulePaths_.begin(), modulePaths_.end(), path);
    if (it != modulePaths_.end()) {
        if (checked) modules_->Check(static_cast<unsigned>(it - modulePaths_.begin()));
        return;
    }
    modulePaths_.push_back(path);
    const int i = modules_->Append(u(path));
    if (checked) modules_->Check(static_cast<unsigned>(i));
}

void AgentKeysDialog::addOtherModule() {
#ifdef __WXMSW__
    wxFileDialog dlg(this, "Choose a PKCS#11 module", "", "", "PKCS#11 modules (*.dll)|*.dll|All files (*.*)|*.*",
                     wxFD_OPEN | wxFD_FILE_MUST_EXIST);
#else
    wxFileDialog dlg(this, "Choose a PKCS#11 module", "/usr/lib64/pkcs11", "",
                     "PKCS#11 modules (*.so)|*.so|All files (*)|*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
#endif
    if (dlg.ShowModal() != wxID_OK) return;
    addModule(dlg.GetPath().utf8_string(), true);
    updateButtons();
}

std::vector<std::string> AgentKeysDialog::selectedModules() const {
    std::vector<std::string> out;
    for (unsigned i = 0; i < modulePaths_.size(); ++i)
        if (modules_->IsChecked(i)) out.push_back(modulePaths_[i]);
    return out;
}

void AgentKeysDialog::updateButtons() {
    add_->Enable(agentKeys_.has_value() && (!selectedPaths().empty() || !selectedModules().empty()));
}

std::vector<std::string> AgentKeysDialog::selectedPaths() const {
    std::vector<std::string> out;
    for (long i = 0; i < static_cast<long>(keys_.size()); ++i)
        if (list_->IsItemChecked(i)) out.push_back(keys_[static_cast<std::size_t>(i)].path);
    return out;
}

}  // namespace magshell
