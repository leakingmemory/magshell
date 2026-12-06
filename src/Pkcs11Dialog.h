// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <string>
#include <vector>

#include <wx/dialog.h>

class wxComboBox;

namespace magshell {

// Asks which PKCS#11 provider (smart card, YubiKey PIV, TPM2 module) to add
// to, or remove from, the agent.
class Pkcs11Dialog : public wxDialog {
public:
    Pkcs11Dialog(wxWindow* parent, bool add, const std::vector<std::string>& providers, const std::string& last);
    std::string provider() const;

private:
    wxComboBox* path_ = nullptr;
};

}  // namespace magshell
