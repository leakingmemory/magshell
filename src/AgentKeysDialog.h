// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <string>
#include <vector>

#include <wx/dialog.h>

#include "SshAgent.h"

class wxButton;
class wxListEvent;
class wxListView;
class wxStaticText;

namespace magshell {

// Lists the private keys in ~/.ssh, shows which the agent already holds, and
// lets the user tick the ones to add.
class AgentKeysDialog : public wxDialog {
public:
    // `agentKeys` is nullopt if the agent can't be asked (`agentError` says why).
    // The keys come from the magshell-keys helper; `scanError` says why there are none if it failed.
    AgentKeysDialog(wxWindow* parent, const std::string& sshDir, std::vector<LocalPrivateKey> keys,
                    const std::string& scanError, std::optional<std::vector<AgentIdentity>> agentKeys,
                    const std::string& agentError);

    std::vector<std::string> selectedPaths() const;

private:
    void addRow(const LocalPrivateKey& key, bool checked);
    void addOtherFile();
    void updateButtons();
    bool inAgent(const LocalPrivateKey& key) const;

    std::vector<LocalPrivateKey> keys_;  // row i
    std::optional<std::vector<AgentIdentity>> agentKeys_;
    wxListView* list_ = nullptr;
    wxButton* add_ = nullptr;
    wxStaticText* status_ = nullptr;
};

}  // namespace magshell
