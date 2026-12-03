#include "MainFrame.h"

#include <wx/aboutdlg.h>
#include <wx/artprov.h>
#include <wx/filedlg.h>
#include <wx/imaglist.h>
#include <wx/log.h>
#include <wx/menu.h>
#include <wx/msgdlg.h>
#include <wx/sizer.h>
#include <wx/statusbr.h>

namespace magshell {

namespace {

enum Icon { IconGroup = 0, IconHost = 1 };

// Remembers what a tree item represents so tooltips can show its variables.
class ItemData : public wxTreeItemData {
public:
    ItemData(bool isHost, std::string name) : isHost(isHost), name(std::move(name)) {}
    bool isHost;
    std::string name;
};

wxString formatVars(const VarMap& vars) {
    wxString s;
    for (const auto& [k, v] : vars) {
        if (!s.empty()) s += "\n";
        s += wxString::FromUTF8(k) + " = " + wxString::FromUTF8(v);
    }
    return s;
}

}  // namespace

MainFrame::MainFrame(std::filesystem::path inventoryPath)
    : wxFrame(nullptr, wxID_ANY, "magshell", wxDefaultPosition, wxSize(480, 640)),
      inventoryPath_(std::move(inventoryPath)) {
    auto* fileMenu = new wxMenu;
    fileMenu->Append(wxID_OPEN, "&Open Inventory...\tCtrl+O");
    fileMenu->Append(wxID_REFRESH, "&Reload\tF5");
    fileMenu->AppendSeparator();
    fileMenu->Append(wxID_EXIT);

    auto* helpMenu = new wxMenu;
    helpMenu->Append(wxID_ABOUT);

    auto* menuBar = new wxMenuBar;
    menuBar->Append(fileMenu, "&File");
    menuBar->Append(helpMenu, "&Help");
    SetMenuBar(menuBar);
    CreateStatusBar();

    tree_ = new wxTreeCtrl(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxTR_DEFAULT_STYLE | wxTR_HIDE_ROOT);
    const wxSize iconSize = FromDIP(wxSize(16, 16));
    auto* images = new wxImageList(iconSize.x, iconSize.y);
    images->Add(wxArtProvider::GetBitmap(wxART_FOLDER, wxART_OTHER, iconSize));
    images->Add(wxArtProvider::GetBitmap(wxART_NORMAL_FILE, wxART_OTHER, iconSize));
    tree_->AssignImageList(images);

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(tree_, 1, wxEXPAND);
    SetSizer(sizer);

    Bind(wxEVT_MENU, &MainFrame::onOpen, this, wxID_OPEN);
    Bind(wxEVT_MENU, &MainFrame::onReload, this, wxID_REFRESH);
    Bind(wxEVT_MENU, &MainFrame::onQuit, this, wxID_EXIT);
    Bind(wxEVT_MENU, &MainFrame::onAbout, this, wxID_ABOUT);
    tree_->Bind(wxEVT_TREE_ITEM_GETTOOLTIP, &MainFrame::onTreeTooltip, this);

    loadInventory();
}

void MainFrame::loadInventory() {
    inventory_ = Inventory{};
    const bool ok = inventory_.load(inventoryPath_);
    populateTree();

    const wxString path = wxString::FromUTF8(inventoryPath_.string());
    SetTitle("magshell — " + path);
    SetStatusText(wxString::Format("%zu hosts in %zu groups", inventory_.hostCount(),
                                   inventory_.groupCount()));

    if (!inventory_.warnings().empty()) {
        wxString msg;
        for (const auto& w : inventory_.warnings()) msg += wxString::FromUTF8(w) + "\n";
        if (ok)
            wxLogWarning("%s", msg);
        else
            wxMessageBox("Could not load inventory:\n\n" + msg, "magshell",
                         wxOK | wxICON_ERROR, this);
    }
}

void MainFrame::populateTree() {
    tree_->Freeze();
    tree_->DeleteAllItems();
    const wxTreeItemId root = tree_->AddRoot("all", IconGroup);

    for (const auto& name : inventory_.topLevelGroups()) {
        std::set<std::string> path;
        addGroupNode(root, name, path);
    }

    // Expand top-level groups so the structure is visible at a glance.
    wxTreeItemIdValue cookie;
    for (auto child = tree_->GetFirstChild(root, cookie); child.IsOk();
         child = tree_->GetNextChild(root, cookie))
        tree_->Expand(child);
    tree_->Thaw();
}

void MainFrame::addGroupNode(const wxTreeItemId& parent, const std::string& groupName,
                             std::set<std::string>& path) {
    const Group* g = inventory_.group(groupName);
    if (!g) return;
    if (path.count(groupName)) return;  // guard against children cycles
    path.insert(groupName);

    const wxTreeItemId node = tree_->AppendItem(parent, wxString::FromUTF8(groupName), IconGroup,
                                                -1, new ItemData(false, groupName));
    tree_->SetItemBold(node);

    // group() may return a temporary for "ungrouped", so copy what we need first.
    const auto children = g->children;
    const auto hosts = g->hosts;
    for (const auto& child : children) addGroupNode(node, child, path);
    for (const auto& host : hosts)
        tree_->AppendItem(node, wxString::FromUTF8(host), IconHost, -1, new ItemData(true, host));

    path.erase(groupName);
}

void MainFrame::onOpen(wxCommandEvent&) {
    wxFileDialog dlg(this, "Open Ansible inventory",
                     wxString::FromUTF8(inventoryPath_.parent_path().string()), "",
                     "All files (*)|*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (dlg.ShowModal() != wxID_OK) return;
    inventoryPath_ = std::filesystem::path(dlg.GetPath().utf8_string());
    loadInventory();
}

void MainFrame::onReload(wxCommandEvent&) { loadInventory(); }

void MainFrame::onQuit(wxCommandEvent&) { Close(true); }

void MainFrame::onAbout(wxCommandEvent&) {
    wxAboutDialogInfo info;
    info.SetName("magshell");
    info.SetDescription("Browse hosts from an Ansible inventory.");
    wxAboutBox(info, this);
}

void MainFrame::onTreeTooltip(wxTreeEvent& event) {
    const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(event.GetItem()));
    if (!data) return;
    const VarMap* vars = nullptr;
    if (data->isHost) {
        vars = inventory_.hostVars(data->name);
    } else if (const Group* g = inventory_.group(data->name)) {
        vars = &g->vars;
    }
    if (vars && !vars->empty()) event.SetToolTip(formatVars(*vars));
}

}  // namespace magshell
