#pragma once

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

#include <wx/frame.h>
#include <wx/treectrl.h>

#include "Connection.h"
#include "Inventory.h"

class wxTextCtrl;
class wxAuiNotebook;
class wxAuiNotebookEvent;
class wxBookCtrlEvent;
class wxTreebook;

namespace magshell {

class TerminalView;

class MainFrame : public wxFrame {
public:
    explicit MainFrame(std::filesystem::path inventoryPath);
    ~MainFrame() override;

private:
    void loadInventory();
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

    // One terminal tab running a command (or login shell) on a host.
    struct TerminalTab {
        std::string host;
        std::int64_t session = 0;  // pty session id on that host's connection
        TerminalView* view = nullptr;
        wxString title;
        bool running = true;
    };
    void openTerminal(const std::string& host, const std::string& command);
    void onTerminalExit(std::uint64_t id, const nlohmann::json& exit);
    TerminalTab* findTerminal(std::uint64_t id);
    // The host's page in the host notebook (its own notebook of terminal tabs).
    wxAuiNotebook* hostPage(const std::string& host, bool create);
    void updateHostTab(const std::string& host);
    void removeHostPageIfEmpty(const std::string& host);
    void fitHostList();
    void forgetTerminal(wxWindow* view);  // hangs up its session if still running
    void focusCurrentTerminal();
    Connection* connectedConnection(const std::string& host);
    bool handleShortcut(const wxKeyEvent& event);
    void appendLog(const std::string& host, const wxString& text);

    void onOpen(wxCommandEvent&);
    void onReload(wxCommandEvent&);
    void onQuit(wxCommandEvent&);
    void onAbout(wxCommandEvent&);
    void onConnect(wxCommandEvent&);
    void onConnectSuperuser(wxCommandEvent&);
    void onDisconnect(wxCommandEvent&);
    void onRunCommand(wxCommandEvent&);
    void onOpenShell(wxCommandEvent&);
    void onCloseTab(wxCommandEvent&);
    void onTerminalPageClose(wxAuiNotebookEvent& event);
    void onTerminalPageClosed(wxAuiNotebookEvent& event);
    void onHostPageChanged(wxBookCtrlEvent& event);
    void onTreeActivated(wxTreeEvent& event);
    void onTreeMenu(wxTreeEvent& event);
    void onTreeTooltip(wxTreeEvent& event);

    std::filesystem::path inventoryPath_;
    Inventory inventory_;
    wxTreeCtrl* tree_ = nullptr;
    wxTextCtrl* log_ = nullptr;
    wxTreebook* hostBook_ = nullptr;  // "Log", then one tab per host with terminals
    std::map<std::string, wxAuiNotebook*> hostPages_;
    std::map<std::uint64_t, TerminalTab> terminals_;
    std::uint64_t nextTerminal_ = 1;
    wxString lastCommand_;

    std::map<std::string, std::unique_ptr<Connection>> connections_;
    std::map<std::string, ConnectionState> loggedState_;
    std::set<std::string> elevated_;  // hosts whose connection runs as superuser
    std::map<std::string, std::vector<wxTreeItemId>> hostItems_;
};

}  // namespace magshell
