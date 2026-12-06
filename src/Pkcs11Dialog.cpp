// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Pkcs11Dialog.h"

#include <wx/button.h>
#include <wx/combobox.h>
#include <wx/filedlg.h>
#include <wx/sizer.h>
#include <wx/stattext.h>

namespace magshell {

Pkcs11Dialog::Pkcs11Dialog(wxWindow* parent, bool add, const std::vector<std::string>& providers,
                           const std::string& last)
    : wxDialog(parent, wxID_ANY, add ? "Add PKCS#11 Provider to Agent" : "Remove PKCS#11 Provider from Agent") {
    auto* intro = new wxStaticText(
        this, wxID_ANY,
        add ? "The agent loads the keys of a PKCS#11 module, such as a smart card, a YubiKey's PIV keys or the "
              "TPM (libtpm2_pkcs11). You'll be asked for its PIN or passphrase."
            : "The agent forgets the keys it loaded from this PKCS#11 module.");
    path_ = new wxComboBox(this, wxID_ANY, wxString::FromUTF8(last), wxDefaultPosition, FromDIP(wxSize(460, -1)));
    for (const auto& p : providers) path_->Append(wxString::FromUTF8(p));
    if (last.empty() && !providers.empty()) path_->SetSelection(0);
    auto* browse = new wxButton(this, wxID_ANY, "&Browse...");

    auto* row = new wxBoxSizer(wxHORIZONTAL);
    row->Add(new wxStaticText(this, wxID_ANY, "&Provider:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 8);
    row->Add(path_, 1, wxALIGN_CENTER_VERTICAL);
    row->Add(browse, 0, wxALIGN_CENTER_VERTICAL | wxLEFT, 6);

    auto* buttons = new wxStdDialogButtonSizer;
    auto* ok = new wxButton(this, wxID_OK, add ? "&Add to Agent" : "&Remove from Agent");
    ok->SetDefault();
    buttons->AddButton(ok);
    buttons->AddButton(new wxButton(this, wxID_CANCEL));
    buttons->Realize();

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(intro, 0, wxEXPAND | wxALL, 12);
    sizer->Add(row, 0, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxALL, 12);
    SetSizerAndFit(sizer);
    intro->Wrap(GetClientSize().x - FromDIP(24));
    Fit();
    CentreOnParent();

    auto update = [this, ok] { ok->Enable(!path_->GetValue().Trim().empty()); };
    path_->Bind(wxEVT_TEXT, [update](wxCommandEvent&) { update(); });
    path_->Bind(wxEVT_COMBOBOX, [update](wxCommandEvent&) { update(); });
    browse->Bind(wxEVT_BUTTON, [this, update](wxCommandEvent&) {
#ifdef __WXMSW__
        wxFileDialog dlg(this, "Choose a PKCS#11 module", "", "",
                         "PKCS#11 modules (*.dll)|*.dll|All files (*.*)|*.*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
#else
        wxFileDialog dlg(this, "Choose a PKCS#11 module", "/usr/lib64/pkcs11", "",
                         "PKCS#11 modules (*.so)|*.so|All files (*)|*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
#endif
        if (dlg.ShowModal() == wxID_OK) path_->SetValue(dlg.GetPath());
        update();
    });
    update();
}

std::string Pkcs11Dialog::provider() const {
    wxString v = path_->GetValue();
    return v.Trim(true).Trim(false).utf8_string();
}

}  // namespace magshell
