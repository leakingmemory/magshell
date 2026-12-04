#pragma once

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

namespace magshell {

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

    void connectHost(const std::string& host);
    void disconnectHost(const std::string& host);
    void runCommand(const std::vector<std::string>& hosts);
    void onConnectionStateChanged(const std::string& host);
    void showExecResult(const std::string& host, const nlohmann::json& reply);
    void appendLog(const std::string& host, const wxString& text);

    void onOpen(wxCommandEvent&);
    void onReload(wxCommandEvent&);
    void onQuit(wxCommandEvent&);
    void onAbout(wxCommandEvent&);
    void onConnect(wxCommandEvent&);
    void onDisconnect(wxCommandEvent&);
    void onRunCommand(wxCommandEvent&);
    void onTreeActivated(wxTreeEvent& event);
    void onTreeMenu(wxTreeEvent& event);
    void onTreeTooltip(wxTreeEvent& event);

    std::filesystem::path inventoryPath_;
    Inventory inventory_;
    wxTreeCtrl* tree_ = nullptr;
    wxTextCtrl* log_ = nullptr;
    wxString lastCommand_;

    std::map<std::string, std::unique_ptr<Connection>> connections_;
    std::map<std::string, ConnectionState> loggedState_;
    std::map<std::string, std::vector<wxTreeItemId>> hostItems_;
};

}  // namespace magshell
