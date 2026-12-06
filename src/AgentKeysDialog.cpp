#include "AgentKeysDialog.h"

#include <algorithm>
#include <fstream>
#include <iterator>

#include <wx/button.h>
#include <wx/filedlg.h>
#include <wx/listctrl.h>
#include <wx/msgdlg.h>
#include <wx/settings.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/utils.h>

#include "AuthorizedKeys.h"

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColFile, ColKey, ColFingerprint, ColComment, ColPassphrase, ColAgent };

}  // namespace

AgentKeysDialog::AgentKeysDialog(wxWindow* parent, const std::string& sshDir, std::vector<LocalPrivateKey> keys,
                                 std::optional<std::vector<AgentIdentity>> agentKeys, const std::string& agentError)
    : wxDialog(parent, wxID_ANY, "Add Keys to Agent", wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      agentKeys_(std::move(agentKeys)) {
    wxString where = u(sshDir);
    if (const wxString home = wxGetHomeDir(); where.StartsWith(home + "/")) where = "~" + where.Mid(home.size());
    auto* intro = new wxStaticText(this, wxID_ANY,
                                   "Private keys in " + where + ". Tick the ones to load into ssh-agent; "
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

    auto* empty = new wxStaticText(this, wxID_ANY, "No private keys found there; use Other File... to pick one.");
    empty->Show(keys_.empty());

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* other = new wxButton(this, wxID_ANY, "&Other File...");
    other->SetToolTip("Choose a private key file somewhere else");
    add_ = new wxButton(this, wxID_OK, "&Add to Agent");
    add_->SetDefault();
    buttons->Add(other);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CANCEL), 0, wxRIGHT, 6);
    buttons->Add(add_);

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(intro, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    sizer->Add(status_, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 12);
    sizer->Add(list_, 1, wxEXPAND | wxALL, 12);
    sizer->Add(empty, 0, wxLEFT | wxRIGHT | wxBOTTOM, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizerAndFit(sizer);
    intro->Wrap(list_->GetSize().x);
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
    std::ifstream in(path, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), {});
    const auto info = inspectPrivateKey(text);
    if (!info) {
        wxMessageBox(dlg.GetFilename() + " is not a private key.", "Add Keys to Agent", wxOK | wxICON_WARNING, this);
        return;
    }
    LocalPrivateKey k;
    k.path = path;
    k.name = dlg.GetFilename().utf8_string();
    k.info = *info;
    k.publicBlob = info->publicBlob;
    std::ifstream pubIn(path + ".pub");
    std::string pubLine;
    if (std::getline(pubIn, pubLine))
        if (auto pub = parseAuthorizedKeyLine(pubLine)) {
            if (k.publicBlob.empty()) k.publicBlob = pub->material;
            if (pub->material == k.publicBlob) k.comment = pub->comment;
        }
    addRow(k, true);
    list_->EnsureVisible(static_cast<long>(keys_.size()) - 1);
    updateButtons();
}

void AgentKeysDialog::updateButtons() { add_->Enable(agentKeys_.has_value() && !selectedPaths().empty()); }

std::vector<std::string> AgentKeysDialog::selectedPaths() const {
    std::vector<std::string> out;
    for (long i = 0; i < static_cast<long>(keys_.size()); ++i)
        if (list_->IsItemChecked(i)) out.push_back(keys_[static_cast<std::size_t>(i)].path);
    return out;
}

}  // namespace magshell
