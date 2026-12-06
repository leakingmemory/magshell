// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <cstdint>
#include <deque>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <wx/frame.h>
#include <wx/treectrl.h>
#include <wx/weakref.h>

#include "Connection.h"
#include "Inventory.h"
#include "InventoryEditor.h"
#include "KeysDialog.h"
#include "SshAgent.h"
#include "AccountsDialog.h"
#include "SshAuditDialog.h"
#include "StorageDialog.h"
#include "ContainersDialog.h"
#include "NetworkDialog.h"
#include "GlusterDialog.h"
#include "BrickInspectDialog.h"

class wxTextCtrl;
class wxAuiNotebook;
class wxAuiNotebookEvent;
class wxImageList;
class wxListView;
class wxSimplebook;
class wxProcess;
class wxProcessEvent;

namespace magshell {

class TerminalView;

class MainFrame : public wxFrame {
public:
    // `agent` decides which ssh-agent connections use; stopped with the frame.
    MainFrame(std::filesystem::path inventoryPath, std::unique_ptr<AgentSession> agent);
    ~MainFrame() override;

    void appendLog(const std::string& host, const wxString& text);

private:
    void loadInventory();
    // Re-reads the inventory from the editor's text after an edit and selects
    // the added group (or host) in the tree.
    void inventoryEdited(const std::string& group, const std::string& host = {});
    void updateTitle();
    // Asks what to do with unsaved inventory changes. False: cancelled.
    bool settleUnsavedInventory(const wxString& action);
    std::string selectedGroup() const;  // the selected group, or the group of the selected host
    void onAddGroup(wxCommandEvent&);
    void onAddHost(wxCommandEvent&);
    void onSaveInventory(wxCommandEvent&);
    void populateTree();
    void addGroupNode(const wxTreeItemId& parent, const std::string& groupName,
                      std::set<std::string>& path);
    void refreshHostItems(const std::string& host);
    wxString hostLabel(const std::string& host) const;
    void updateStatusText();

    std::vector<std::string> hostsUnder(const wxTreeItemId& item) const;
    std::vector<std::string> selectedHosts() const;
    ConnectionState stateOf(const std::string& host) const;

    // With a password, connects as superuser (sudo/su), reconnecting if the host
    // is connected as the login user.
    void connectHost(const std::string& host, const std::string* password = nullptr);
    void endTerminals(const std::string& host, const std::string& why);
    void disconnectHost(const std::string& host);
    void runCommand(const std::vector<std::string>& hosts);
    void onConnectionStateChanged(const std::string& host);
    // Questions a host asks while becoming superuser (one-time codes, ...),
    // shown one at a time; answers go to the connection that asked.
    struct HostPrompt {
        std::string host;
        std::string prompt;
        std::shared_ptr<Connection*> connection;  // the one that asked
    };
    std::deque<HostPrompt> prompts_;
    bool promptShowing_ = false;
    void showNextPrompt();

    // One terminal running the command (or a login shell) on one host.
    struct TerminalTab {
        std::string host;
        std::uint64_t tab = 0;     // the CommandTab it belongs to
        std::int64_t session = 0;  // pty session id on that host's connection
        TerminalView* view = nullptr;
        bool running = true;
        bool ok = false;           // exited with status 0
        wxString mark;             // short exit status: "0", "sig 9", "!"
    };
    // A notebook tab for one run of a command (or shell) on a set of hosts:
    // a host list beside the selected host's terminal. Closing the tab ends
    // every session in it; each run gets a new tab.
    struct CommandTab {
        wxWindow* page = nullptr;
        wxListView* hosts = nullptr;  // row i <-> book page i <-> terminals[i]
        wxSimplebook* book = nullptr;
        wxString title;
        std::vector<std::uint64_t> terminals;
    };
    // `title` names the tab (else the command does).
    void openCommandTab(const std::vector<std::string>& hosts, const std::string& command,
                        const wxString& title = {});
    void startTerminal(std::uint64_t tabId, const std::string& host, const std::string& command);
    void onTerminalExit(std::uint64_t id, const nlohmann::json& exit);
    void updateTabTitle(std::uint64_t tabId);
    TerminalTab* findTerminal(std::uint64_t id);
    CommandTab* currentTab(std::uint64_t* id = nullptr);
    void closeCommandTab(std::uint64_t tabId);  // hangs up its running sessions
    void selectHostInTab(int delta);            // next/previous host in the current tab
    void focusCurrentTerminal();
    Connection* connectedConnection(const std::string& host);
    bool handleShortcut(const wxKeyEvent& event);

    // ssh-add, with magshell itself as the passphrase prompt; logs the outcome.
    void runSshAdd(const std::vector<std::string>& args, const wxString& what);
    // Runs it after the ssh-add runs before it, so prompts come one at a time.
    void queueSshAdd(const std::vector<std::string>& args, const wxString& what);
    std::deque<std::pair<std::vector<std::string>, wxString>> sshAddQueue_;
    void onSshAddEnded(wxProcessEvent& event);
    void openAgentKeysDialog();
    // Asks for a PKCS#11 module and runs ssh-add -s (add) or -e (remove) with it.
    void choosePkcs11Provider(bool add);
    void onStartPrivateAgent(wxCommandEvent&);
    void onReturnToSessionAgent(wxCommandEvent&);
    std::unique_ptr<AgentSession> agent_;
    struct SshAddRun {
        wxProcess* process = nullptr;
        wxString what;
        bool list = false;
    };
    std::map<long, SshAddRun> sshAdds_;  // by pid

    void onOpen(wxCommandEvent&);
    void onReload(wxCommandEvent&);
    void onQuit(wxCommandEvent&);
    void onAbout(wxCommandEvent&);
    void onListKeys(wxCommandEvent&);
    void openAccountsDialog();
    void openStorageDialog();
    void openContainersDialog();
    void openNetworkDialog();
    void openGlusterDialog();
    void readGluster(std::uint64_t dialogId);
    void readBricks(std::uint64_t dialogId, const std::string& volume, const std::string& path);
    void readNetwork(std::uint64_t dialogId);
    void readContainers(std::uint64_t dialogId);
    void readStorage(std::uint64_t dialogId);
    void readAccounts(std::uint64_t dialogId);
    // Opens a keys dialog for the selection; `add` starts the add-key flow.
    void openKeysDialog(bool add);
    void appendKeys(std::uint64_t dialogId, const std::vector<KeysDialog::Append>& edits);
    // Sends a key edit, logs the outcome and re-reads the host into the dialog.
    void sendKeyEdit(std::uint64_t dialogId, const std::string& host, const nlohmann::json& req,
                     const std::string& action, const std::string& what);
    // Reads authorized_keys for the dialog's hosts (or just `only`).
    void readKeys(std::uint64_t dialogId, const std::vector<std::string>* only = nullptr);
    KeysDialog* keyDialog(std::uint64_t dialogId);
    void commentOutKeys(std::uint64_t dialogId, const std::vector<KeysDialog::CommentOut>& edits);
    // Checks the SSH algorithms of the selected connected hosts.
    void openAuditDialog();
    void runAudit(std::uint64_t dialogId);
    SshAuditDialog* auditDialog(std::uint64_t dialogId);
    void onConnect(wxCommandEvent&);
    void onConnectSuperuser(wxCommandEvent&);
    void onDisconnect(wxCommandEvent&);
    void onRunCommand(wxCommandEvent&);
    void onOpenShell(wxCommandEvent&);
    void onCloseTab(wxCommandEvent&);
    void onNotebookPageClose(wxAuiNotebookEvent& event);
    void onTreeActivated(wxTreeEvent& event);
    void onTreeMenu(wxTreeEvent& event);
    void onTreeTooltip(wxTreeEvent& event);

    std::filesystem::path inventoryPath_;
    InventoryEditor editor_;  // the inventory files' text; inventory_ is parsed from it
    Inventory inventory_;
    wxTreeCtrl* tree_ = nullptr;
    wxTextCtrl* log_ = nullptr;
    wxAuiNotebook* notebook_ = nullptr;  // one CommandTab per page
    std::unique_ptr<wxImageList> statusImages_;  // shared by the tabs' host lists
    std::map<std::uint64_t, CommandTab> tabs_;
    std::uint64_t nextTab_ = 1;
    std::map<std::uint64_t, TerminalTab> terminals_;
    std::uint64_t nextTerminal_ = 1;
    wxString lastCommand_;
    // Open key dialogs by id; replies arriving after a dialog closed are dropped.
    std::map<std::uint64_t, wxWeakRef<KeysDialog>> keyDialogs_;
    // What each entry of a keys dialog is: a host's login account (user and
    // path empty), or one account's file on a host read as superuser.
    struct KeyTarget {
        std::string host;
        std::string user;
        std::string path;
    };
    std::map<std::uint64_t, std::map<std::string, KeyTarget>> keyTargets_;  // by dialog, then entry
    KeyTarget keyTarget(std::uint64_t dialogId, const std::string& entry) const;
    std::uint64_t nextKeyDialog_ = 1;
    std::map<std::uint64_t, wxWeakRef<SshAuditDialog>> auditDialogs_;
    std::map<std::uint64_t, wxWeakRef<AccountsDialog>> accountDialogs_;
    std::map<std::uint64_t, wxWeakRef<StorageDialog>> storageDialogs_;
    std::map<std::uint64_t, wxWeakRef<ContainersDialog>> containerDialogs_;
    std::map<std::uint64_t, wxWeakRef<NetworkDialog>> networkDialogs_;
    std::map<std::uint64_t, wxWeakRef<GlusterDialog>> glusterDialogs_;
    std::map<std::uint64_t, wxWeakRef<BrickInspectDialog>> brickDialogs_;
    std::uint64_t nextAuditDialog_ = 1;

    std::map<std::string, std::unique_ptr<Connection>> connections_;
    std::map<std::string, ConnectionState> loggedState_;
    std::set<std::string> elevated_;  // hosts whose connection runs as superuser
    std::map<std::string, std::vector<wxTreeItemId>> hostItems_;
};

}  // namespace magshell
