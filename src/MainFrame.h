#pragma once

#include <filesystem>
#include <set>
#include <string>

#include <wx/frame.h>
#include <wx/treectrl.h>

#include "Inventory.h"

namespace magshell {

class MainFrame : public wxFrame {
public:
    explicit MainFrame(std::filesystem::path inventoryPath);

private:
    void loadInventory();
    void populateTree();
    void addGroupNode(const wxTreeItemId& parent, const std::string& groupName,
                      std::set<std::string>& path);

    void onOpen(wxCommandEvent&);
    void onReload(wxCommandEvent&);
    void onQuit(wxCommandEvent&);
    void onAbout(wxCommandEvent&);
    void onTreeTooltip(wxTreeEvent& event);

    std::filesystem::path inventoryPath_;
    Inventory inventory_;
    wxTreeCtrl* tree_ = nullptr;
};

}  // namespace magshell
