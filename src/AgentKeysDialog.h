// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <string>
#include <vector>

#include <wx/dialog.h>

#include "SshAgent.h"

class wxButton;
class wxListEvent;
class wxCheckListBox;
class wxListView;
class wxStaticText;

namespace magshell {

// Lists the private keys in ~/.ssh (showing which the agent already holds)
// and the PKCS#11 modules on the system (smart cards, YubiKey PIV, TPM), and
// lets the user tick the ones to add to the agent in one go.
class AgentKeysDialog : public wxDialog {
public:
    // `agentKeys` is nullopt if the agent can't be asked (`agentError` says why).
    // The keys come from the magshell-keys helper; `scanError` says why there are none if it failed.
    AgentKeysDialog(wxWindow* parent, const std::string& sshDir, std::vector<LocalPrivateKey> keys,
                    const std::string& scanError, std::optional<std::vector<AgentIdentity>> agentKeys,
                    const std::string& agentError, const std::vector<std::string>& modules = {},
                    const std::vector<std::string>& rememberedModules = {});

    std::vector<std::string> selectedPaths() const;
    std::vector<std::string> selectedModules() const;  // PKCS#11 modules, for ssh-add -s

private:
    void addRow(const LocalPrivateKey& key, bool checked);
    void addOtherFile();
    void addModule(const std::string& path, bool checked);
    void addOtherModule();
    void updateButtons();
    bool inAgent(const LocalPrivateKey& key) const;

    std::vector<LocalPrivateKey> keys_;  // row i
    std::optional<std::vector<AgentIdentity>> agentKeys_;
    wxListView* list_ = nullptr;
    wxCheckListBox* modules_ = nullptr;
    std::vector<std::string> modulePaths_;  // modules_ item i
    wxButton* add_ = nullptr;
    wxStaticText* status_ = nullptr;
};

}  // namespace magshell
