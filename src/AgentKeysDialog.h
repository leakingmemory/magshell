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
    AgentKeysDialog(wxWindow* parent, const std::string& sshDir, std::vector<LocalPrivateKey> keys,
                    std::optional<std::vector<AgentIdentity>> agentKeys, const std::string& agentError);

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
