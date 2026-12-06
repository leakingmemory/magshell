// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "MainFrame.h"

#include <functional>

#include <wx/aboutdlg.h>
#include <wx/artprov.h>
#include <wx/bmpbndl.h>
#include <wx/iconbndl.h>
#include <wx/datetime.h>
#include <wx/aui/auibook.h>
#include <wx/config.h>
#include <wx/filedlg.h>
#include <wx/imaglist.h>
#include <wx/listctrl.h>
#include <wx/log.h>
#include <wx/menu.h>
#include <wx/process.h>
#include <wx/sstream.h>
#include <wx/stdpaths.h>
#include <wx/utils.h>
#include <wx/msgdlg.h>
#include <wx/simplebook.h>
#include <wx/sizer.h>
#include <wx/splitter.h>
#include <wx/statusbr.h>
#include <wx/textctrl.h>
#include <wx/textdlg.h>

#include "AppIcon.h"
#include "AgentKeysDialog.h"
#include "KeyScan.h"
#include "Pkcs11Dialog.h"
#include "SshAgent.h"
#include "InventoryDialogs.h"
#include "KeysDialog.h"
#include "SshAudit.h"
#include "SshAuditDialog.h"
#include "TerminalView.h"

using nlohmann::json;

namespace magshell {

namespace {

enum Icon { IconGroup, IconHost, IconConnecting, IconConnected, IconFailed };

enum {
    ID_Connect = wxID_HIGHEST + 1,
    ID_ConnectSuperuser,
    ID_Disconnect,
    ID_RunCommand,
    ID_OpenShell,
    ID_CloseTab,
    ID_NextHost,
    ID_ListKeys,
    ID_AddKey,
    ID_AuditAccounts,
    ID_Storage,
    ID_Containers,
    ID_Network,
    ID_Gluster,
    ID_PrevHost,
    ID_AuditSsh,
    ID_AddGroup,
    ID_AddHost,
    ID_SaveInventory,
    ID_AgentAddKeys,
    ID_AgentList,
    ID_AgentPrivate,
    ID_AgentSecurityKey,
    ID_AgentPkcs11Remove,
    ID_AgentSession,
};

// The application icon at the sizes window managers ask for.
const wxIconBundle& appIcons() {
    static const wxIconBundle icons = [] {
        const std::string svg(kAppIconSvg);
        const wxBitmapBundle bundle = wxBitmapBundle::FromSVG(svg.c_str(), wxSize(256, 256));
        wxIconBundle b;
        for (const int n : {16, 24, 32, 48, 64, 128, 256}) {
            wxIcon icon;
            icon.CopyFromBitmap(bundle.GetBitmap(wxSize(n, n)));
            b.AddIcon(icon);
        }
        return b;
    }();
    return icons;
}

// Icons in the command tabs' host lists.
enum StatusIcon { StatusRunning, StatusOk, StatusFailed };

// Remembers what a tree item represents.
class ItemData : public wxTreeItemData {
public:
    ItemData(bool isHost, std::string name) : isHost(isHost), name(std::move(name)) {}
    bool isHost;
    std::string name;
};

int iconFor(ConnectionState state) {
    switch (state) {
    case ConnectionState::Connecting: return IconConnecting;
    case ConnectionState::Connected: return IconConnected;
    case ConnectionState::Failed: return IconFailed;
    case ConnectionState::Disconnected: break;
    }
    return IconHost;
}

wxString formatVars(const VarMap& vars) {
    wxString s;
    for (const auto& [k, v] : vars) {
        if (!s.empty()) s += "\n";
        s += wxString::FromUTF8(k) + " = " + wxString::FromUTF8(v);
    }
    return s;
}

// OS name with version. Rolling-release distros (e.g. Gentoo) have no version
// in os-release, so fall back to the kernel version there.
wxString describeOs(const json& info) {
    wxString os = wxString::FromUTF8(info.value("os", "?"));
    if (info.value("system", "") == "Linux" && os.find_first_of("0123456789") == wxString::npos) {
        const std::string release = info.value("release", "");
        os += ", kernel " + wxString::FromUTF8(release.substr(0, release.find('-')));
    }
    return os;
}

wxString describeLatency(const std::optional<std::chrono::milliseconds>& latency) {
    if (!latency) return {};
    return latency->count() < 1 ? wxString("<1 ms") : wxString::Format("%lld ms",
                                                                    static_cast<long long>(latency->count()));
}

wxString describeInfo(const json& info) {
    if (!info.is_object()) return {};
    return describeOs(info) + ", Python " +
           wxString::FromUTF8(info.value("python", "?")) + " (" +
           wxString::FromUTF8(info.value("executable", "?")) + "), user " +
           wxString::FromUTF8(info.value("user", "?"));
}

}  // namespace

MainFrame::MainFrame(std::filesystem::path inventoryPath, std::unique_ptr<AgentSession> agent)
    : wxFrame(nullptr, wxID_ANY, "magshell", wxDefaultPosition, wxSize(1280, 800)),
      agent_(agent ? std::move(agent) : std::make_unique<AgentSession>()),
      inventoryPath_(std::move(inventoryPath)) {
    SetIcons(appIcons());
    auto* fileMenu = new wxMenu;
    // Shortcuts use Ctrl+Shift so plain Ctrl/F-keys keep working inside terminals.
    fileMenu->Append(wxID_OPEN, "&Open Inventory...\tCtrl+Shift+O");
    fileMenu->Append(wxID_REFRESH, "&Reload Inventory\tCtrl+Shift+R");
    fileMenu->AppendSeparator();
    fileMenu->Append(ID_AddGroup, "Add &Group...", "Add a group to the inventory");
    fileMenu->Append(ID_AddHost, "Add &Host...", "Add a host to the inventory");
    fileMenu->Append(ID_SaveInventory, "&Save Inventory", "Write the added groups and hosts to the inventory file");
    fileMenu->AppendSeparator();
    fileMenu->Append(wxID_EXIT);

    auto* hostMenu = new wxMenu;
    hostMenu->Append(ID_Connect, "&Connect\tCtrl+Shift+K", "Connect to the selected host or group");
    hostMenu->Append(ID_ConnectSuperuser, "Connect as &Superuser...\tCtrl+Shift+S",
                     "Connect as root with sudo (Linux) or su (FreeBSD), using one password "
                     "for all selected hosts");
    hostMenu->Append(ID_Disconnect, "&Disconnect\tCtrl+Shift+D");
    hostMenu->AppendSeparator();
    hostMenu->Append(ID_RunCommand, "&Run Command...\tCtrl+Shift+E",
                     "Run a command in a terminal tab on each connected host in the selection");
    hostMenu->Append(ID_OpenShell, "Open &Shell\tCtrl+Shift+T",
                     "Open a login shell in a terminal tab on each connected host in the selection");
    hostMenu->Append(ID_Storage, "Show St&orage...\tCtrl+Shift+F",
                     "Show the filesystems, ZFS pools, LVM volume groups and disks of the selected connected "
                     "hosts, with their usage");
    hostMenu->Append(ID_Containers, "Show Conta&iners...\tCtrl+Shift+I",
                     "Show the docker and podman containers on the selected connected hosts, and open a shell "
                     "inside one");
    hostMenu->Append(ID_Network, "Show Net&work...\tCtrl+Shift+N",
                     "Show the interfaces, bridges, tunnels and addresses of the selected connected hosts");
    hostMenu->Append(ID_Gluster, "Show Gluster&FS...",
                     "Show the GlusterFS volumes, bricks and clients among the selected connected hosts");
    hostMenu->AppendSeparator();
    hostMenu->Append(ID_NextHost, "&Next Host in Tab\tCtrl+Shift+PgDn");
    hostMenu->Append(ID_PrevHost, "&Previous Host in Tab\tCtrl+Shift+PgUp");
    hostMenu->Append(ID_CloseTab, "Close &Tab\tCtrl+Shift+W",
                     "Close the current tab, hanging up everything still running in it");

    auto* keysMenu = new wxMenu;
    keysMenu->Append(ID_ListKeys, "&List Authorized Keys...\tCtrl+Shift+A",
                     "Show the keys in ~/.ssh/authorized_keys on the selected connected hosts");
    keysMenu->Append(ID_AddKey, "&Add Key...",
                     "Add a public key to ~/.ssh/authorized_keys on the selected connected hosts");
    keysMenu->AppendSeparator();
    keysMenu->Append(ID_AuditAccounts, "Audit Login &Accounts...",
                     "Show which accounts have a password and which can log in, on the selected hosts "
                     "connected as superuser");
    keysMenu->Append(ID_AuditSsh, "Check SSH &Algorithms...",
                     "Check that the selected connected hosts use a post-quantum key exchange and "
                     "offer no ciphers or MACs with known flaws");

    // ssh-agent: what it holds, and which agent magshell's connections use.
    auto* agentMenu = new wxMenu;
    agentMenu->Append(ID_AgentAddKeys, "&Add Keys...",
                     "Choose keys from ~/.ssh and PKCS#11 modules (smart cards, YubiKey PIV, TPM) to load into ssh-agent");
    agentMenu->Append(ID_AgentSecurityKey, "Load Keys from &Security Key",
                     "Load the resident keys on a FIDO security key (e.g. a YubiKey) into ssh-agent; "
                     "asks for the key's PIN");
    agentMenu->Append(ID_AgentPkcs11Remove, "&Remove PKCS#11 Provider...",
                     "Make ssh-agent forget a PKCS#11 module's keys (ssh-add -e)");
    agentMenu->Append(ID_AgentList, "&List Keys", "Show the keys ssh-agent holds in the log");
    agentMenu->AppendSeparator();
    agentMenu->Append(ID_AgentPrivate, "Start a &Private Agent...",
                     "Use a new, empty ssh-agent of magshell's own instead of the session's");
    agentMenu->Append(ID_AgentSession, "Return to the S&ession's Agent",
                     "Stop magshell's private agent and use the session's agent again");

    auto* helpMenu = new wxMenu;
    helpMenu->Append(wxID_ABOUT);

    auto* menuBar = new wxMenuBar;
    menuBar->Append(fileMenu, "&File");
    menuBar->Append(hostMenu, "&Host");
    menuBar->Append(keysMenu, "&Keys");
    menuBar->Append(agentMenu, "&Agent");
    menuBar->Append(helpMenu, "&Help");
    SetMenuBar(menuBar);
    CreateStatusBar();

    auto* splitter = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                          wxSP_LIVE_UPDATE | wxSP_3D);
    splitter->SetMinimumPaneSize(FromDIP(120));
    splitter->SetSashGravity(0.0);  // extra width goes to the terminals

    // Left: the inventory above the log.
    auto* left = new wxSplitterWindow(splitter, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                      wxSP_LIVE_UPDATE | wxSP_3D);
    left->SetMinimumPaneSize(FromDIP(60));
    left->SetSashGravity(1.0);  // extra height goes to the inventory

    tree_ = new wxTreeCtrl(left, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxTR_DEFAULT_STYLE | wxTR_HIDE_ROOT);
    const wxSize iconSize = FromDIP(wxSize(16, 16));
    auto* images = new wxImageList(iconSize.x, iconSize.y);
    for (const auto& art : {wxART_FOLDER, wxART_NORMAL_FILE, wxART_GO_FORWARD, wxART_TICK_MARK,
                            wxART_CROSS_MARK})
        images->Add(wxArtProvider::GetBitmap(art, wxART_OTHER, iconSize));
    tree_->AssignImageList(images);

    log_ = new wxTextCtrl(left, wxID_ANY, "", wxDefaultPosition, wxDefaultSize,
                          wxTE_MULTILINE | wxTE_READONLY | wxTE_DONTWRAP | wxTE_RICH2);
    log_->SetFont(wxFont(wxFontInfo(9).Family(wxFONTFAMILY_TELETYPE)));
    left->SplitHorizontally(tree_, log_, -FromDIP(220));

    // Right: one tab per command run.
    notebook_ = new wxAuiNotebook(splitter, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                  wxAUI_NB_DEFAULT_STYLE | wxAUI_NB_CLOSE_ON_ALL_TABS);
    statusImages_ = std::make_unique<wxImageList>(iconSize.x, iconSize.y);
    for (const auto& art : {wxART_GO_FORWARD, wxART_TICK_MARK, wxART_CROSS_MARK})
        statusImages_->Add(wxArtProvider::GetBitmap(art, wxART_OTHER, iconSize));

    splitter->SplitVertically(left, notebook_, FromDIP(460));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(splitter, 1, wxEXPAND);
    SetSizer(sizer);

    Bind(wxEVT_MENU, &MainFrame::onOpen, this, wxID_OPEN);
    Bind(wxEVT_MENU, &MainFrame::onReload, this, wxID_REFRESH);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openAgentKeysDialog(); }, ID_AgentAddKeys);
    Bind(wxEVT_MENU, &MainFrame::onStartPrivateAgent, this, ID_AgentPrivate);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { choosePkcs11Provider(false); }, ID_AgentPkcs11Remove);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { runSshAdd({"-K"}, "keys from the security key"); }, ID_AgentSecurityKey);
    Bind(wxEVT_MENU, &MainFrame::onReturnToSessionAgent, this, ID_AgentSession);
#ifdef __WXMSW__
    // Windows' agent is a system service; magshell can't run one of its own there.
    Bind(wxEVT_UPDATE_UI, [](wxUpdateUIEvent& e) { e.Enable(false); }, ID_AgentPrivate);
#else
    Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent& e) { e.Enable(agent_->hasSessionAgent() && !agent_->usingPrivate()); },
         ID_AgentPrivate);
#endif
    Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent& e) { e.Enable(agent_->hasSessionAgent() && agent_->usingPrivate()); },
         ID_AgentSession);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { runSshAdd({"-l"}, "list"); }, ID_AgentList);
    Bind(wxEVT_END_PROCESS, &MainFrame::onSshAddEnded, this);
    Bind(wxEVT_MENU, &MainFrame::onAddGroup, this, ID_AddGroup);
    Bind(wxEVT_MENU, &MainFrame::onAddHost, this, ID_AddHost);
    Bind(wxEVT_MENU, &MainFrame::onSaveInventory, this, ID_SaveInventory);
    Bind(wxEVT_UPDATE_UI, [this](wxUpdateUIEvent& e) { e.Enable(editor_.modified()); }, ID_SaveInventory);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent& e) {
        if (e.CanVeto() && !settleUnsavedInventory("quitting")) {
            e.Veto();
            return;
        }
        e.Skip();
    });
    Bind(wxEVT_MENU, &MainFrame::onQuit, this, wxID_EXIT);
    Bind(wxEVT_MENU, &MainFrame::onAbout, this, wxID_ABOUT);
    Bind(wxEVT_MENU, &MainFrame::onConnect, this, ID_Connect);
    Bind(wxEVT_MENU, &MainFrame::onListKeys, this, ID_ListKeys);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openKeysDialog(true); }, ID_AddKey);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openAccountsDialog(); }, ID_AuditAccounts);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openStorageDialog(); }, ID_Storage);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openContainersDialog(); }, ID_Containers);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openNetworkDialog(); }, ID_Network);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openGlusterDialog(); }, ID_Gluster);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { openAuditDialog(); }, ID_AuditSsh);
    Bind(wxEVT_MENU, &MainFrame::onConnectSuperuser, this, ID_ConnectSuperuser);
    Bind(wxEVT_MENU, &MainFrame::onDisconnect, this, ID_Disconnect);
    Bind(wxEVT_MENU, &MainFrame::onRunCommand, this, ID_RunCommand);
    Bind(wxEVT_MENU, &MainFrame::onOpenShell, this, ID_OpenShell);
    Bind(wxEVT_MENU, &MainFrame::onCloseTab, this, ID_CloseTab);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { selectHostInTab(+1); }, ID_NextHost);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { selectHostInTab(-1); }, ID_PrevHost);
    notebook_->Bind(wxEVT_AUINOTEBOOK_PAGE_CLOSE, &MainFrame::onNotebookPageClose, this);
    notebook_->Bind(wxEVT_AUINOTEBOOK_PAGE_CHANGED, [this](wxAuiNotebookEvent& e) {
        focusCurrentTerminal();
        e.Skip();
    });
    tree_->Bind(wxEVT_TREE_ITEM_ACTIVATED, &MainFrame::onTreeActivated, this);
    tree_->Bind(wxEVT_TREE_ITEM_MENU, &MainFrame::onTreeMenu, this);
    tree_->Bind(wxEVT_TREE_ITEM_GETTOOLTIP, &MainFrame::onTreeTooltip, this);

    loadInventory();
}

MainFrame::~MainFrame() {
    // ssh-add runs still going (waiting on a passphrase) clean up after themselves.
    for (auto& [pid, run] : sshAdds_) run.process->Detach();
    sshAdds_.clear();
    // Terminates every ssh process and joins its reader thread; their last
    // callbacks are queued on this (still alive) frame and dropped with it.
    connections_.clear();
    terminals_.clear();
    tabs_.clear();
}

// ---------------------------------------------------------------- inventory

void MainFrame::loadInventory() {
    const bool ok = editor_.load(inventoryPath_);
    inventory_ = editor_.inventory();
    populateTree();
    updateTitle();
    updateStatusText();

    std::vector<std::string> warnings = editor_.warnings();
    for (const auto& w : inventory_.warnings()) warnings.push_back(w);
    if (!warnings.empty()) {
        wxString msg;
        for (const auto& w : warnings) msg += wxString::FromUTF8(w) + "\n";
        if (ok)
            wxLogWarning("%s", msg);
        else
            wxMessageBox("Could not load inventory:\n\n" + msg, "magshell",
                         wxOK | wxICON_ERROR, this);
    }
}

void MainFrame::updateTitle() {
    const wxString path = wxString::FromUTF8(inventoryPath_.string());
    SetTitle((editor_.modified() ? "*" : "") + wxString::FromUTF8("magshell — ") + path);
}

void MainFrame::inventoryEdited(const std::string& group, const std::string& host) {
    inventory_ = editor_.inventory();
    populateTree();
    updateTitle();
    updateStatusText();

    // Select what was added: the host under that group, or the group itself.
    std::function<wxTreeItemId(const wxTreeItemId&)> find = [&](const wxTreeItemId& parent) -> wxTreeItemId {
        wxTreeItemIdValue cookie;
        for (auto c = tree_->GetFirstChild(parent, cookie); c.IsOk(); c = tree_->GetNextChild(parent, cookie)) {
            const auto* d = dynamic_cast<ItemData*>(tree_->GetItemData(c));
            if (d && !d->isHost && d->name == group) {
                if (host.empty()) return c;
                wxTreeItemIdValue hc;
                for (auto h = tree_->GetFirstChild(c, hc); h.IsOk(); h = tree_->GetNextChild(c, hc)) {
                    const auto* hd = dynamic_cast<ItemData*>(tree_->GetItemData(h));
                    if (hd && hd->isHost && hd->name == host) return h;
                }
            }
            if (const wxTreeItemId f = find(c); f.IsOk()) return f;
        }
        return {};
    };
    if (const wxTreeItemId item = find(tree_->GetRootItem()); item.IsOk()) {
        tree_->EnsureVisible(item);
        tree_->SelectItem(item);
    }
}

bool MainFrame::settleUnsavedInventory(const wxString& action) {
    if (!editor_.modified()) return true;
    const int answer = wxMessageBox("The inventory has unsaved changes. Save them before " + action + "?",
                                    "Unsaved Inventory", wxYES_NO | wxCANCEL | wxICON_QUESTION, this);
    if (answer == wxCANCEL) return false;
    if (answer == wxNO) return true;
    if (const std::string err = editor_.save(); !err.empty()) {
        wxMessageBox("Could not save the inventory:\n\n" + wxString::FromUTF8(err), "Save Inventory",
                     wxOK | wxICON_ERROR, this);
        return false;
    }
    appendLog("inventory", "saved " + wxString::FromUTF8(inventoryPath_.string()));
    updateTitle();
    return true;
}

std::string MainFrame::selectedGroup() const {
    wxTreeItemId item = tree_->GetSelection();
    while (item.IsOk() && item != tree_->GetRootItem()) {
        if (const auto* d = dynamic_cast<ItemData*>(tree_->GetItemData(item)); d && !d->isHost)
            return d->name == "ungrouped" ? std::string() : d->name;
        item = tree_->GetItemParent(item);
    }
    return {};
}

void MainFrame::onAddGroup(wxCommandEvent&) {
    AddGroupDialog dlg(this, inventory_.groupNames(), selectedGroup(),
                       [this](const std::string& name, const std::string& parent) {
                           InventoryEditor trial = editor_;
                           InventoryCheck c;
                           c.error = trial.addGroup(name, parent);
                           c.where = parent.empty() ? "Adds the section [" + name + "]."
                                                    : "Adds " + name + " to [" + parent + ":children].";
                           return c;
                       });
    if (dlg.ShowModal() != wxID_OK) return;
    if (const std::string err = editor_.addGroup(dlg.name(), dlg.parentGroup()); !err.empty()) {
        wxMessageBox(wxString::FromUTF8(err), "Add Group", wxOK | wxICON_ERROR, this);
        return;
    }
    appendLog("inventory", "added group " + wxString::FromUTF8(dlg.name()) +
                               (dlg.parentGroup().empty() ? wxString() : " in " + wxString::FromUTF8(dlg.parentGroup())) +
                               " (not saved yet)");
    inventoryEdited(dlg.name());
}

void MainFrame::onAddHost(wxCommandEvent&) {
    AddHostDialog dlg(this, inventory_.groupNames(), selectedGroup(),
                      [this](const std::string& name, const std::string& group, const VarMap& vars) {
                          InventoryEditor trial = editor_;
                          InventoryCheck c;
                          c.error = trial.addHost(name, group, vars);
                          const auto hosts = Inventory::expandHostPattern(name);
                          c.where = "Adds to [" + (group.empty() ? std::string("ungrouped") : group) + "]:  " +
                                    InventoryEditor::hostLine(name, vars);
                          if (hosts.size() > 1)
                              c.where += "\n(" + std::to_string(hosts.size()) + " hosts: " + hosts.front() +
                                         " ... " + hosts.back() + ")";
                          return c;
                      });
    if (dlg.ShowModal() != wxID_OK) return;
    if (const std::string err = editor_.addHost(dlg.name(), dlg.group(), dlg.vars()); !err.empty()) {
        wxMessageBox(wxString::FromUTF8(err), "Add Host", wxOK | wxICON_ERROR, this);
        return;
    }
    const std::string group = dlg.group().empty() ? "ungrouped" : dlg.group();
    appendLog("inventory", "added host " + wxString::FromUTF8(dlg.name()) + " to " + wxString::FromUTF8(group) +
                               " (not saved yet)");
    const auto hosts = Inventory::expandHostPattern(dlg.name());
    inventoryEdited(group, hosts.front());
}

void MainFrame::onSaveInventory(wxCommandEvent&) {
    if (const std::string err = editor_.save(); !err.empty()) {
        wxMessageBox("Could not save the inventory:\n\n" + wxString::FromUTF8(err), "Save Inventory",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    appendLog("inventory", "saved " + wxString::FromUTF8(inventoryPath_.string()));
    updateTitle();
}

void MainFrame::populateTree() {
    tree_->Freeze();
    tree_->DeleteAllItems();
    hostItems_.clear();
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

    // Connections survive a reload; show their state on the new items.
    for (const auto& [host, conn] : connections_) refreshHostItems(host);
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
    for (const auto& host : hosts) {
        const wxTreeItemId item = tree_->AppendItem(node, wxString::FromUTF8(host), IconHost, -1,
                                                    new ItemData(true, host));
        hostItems_[host].push_back(item);
    }

    path.erase(groupName);
}

wxString MainFrame::hostLabel(const std::string& host) const {
    wxString label = wxString::FromUTF8(host);
    const auto it = connections_.find(host);
    if (it == connections_.end()) return label;
    const Connection& conn = *it->second;

    const wxString sep = wxString::FromUTF8("   —   ");
    const wxString dot = wxString::FromUTF8("  ·  ");
    switch (conn.state()) {
    case ConnectionState::Disconnected: break;
    case ConnectionState::Connecting: label += sep + wxString::FromUTF8("connecting…"); break;
    case ConnectionState::Connected: {
        const json info = conn.info();
        label += sep;
        if (elevated_.count(host)) label += "as " + wxString::FromUTF8(info.value("user", "?")) + dot;
        label += describeOs(info) + dot + "Python " +
                 wxString::FromUTF8(info.value("python", "?"));
        if (const wxString ping = describeLatency(conn.latency()); !ping.empty())
            label += dot + ping;
        break;
    }
    case ConnectionState::Failed: {
        wxString why = wxString::FromUTF8(conn.detail());
        if (why.length() > 70) why = why.Left(69) + wxString::FromUTF8("…");
        label += sep + "failed: " + why;
        break;
    }
    }
    return label;
}

void MainFrame::refreshHostItems(const std::string& host) {
    const auto it = hostItems_.find(host);
    if (it == hostItems_.end()) return;
    const int icon = iconFor(stateOf(host));
    const wxString label = hostLabel(host);
    for (const auto& item : it->second) {
        tree_->SetItemImage(item, icon);
        if (tree_->GetItemText(item) != label) tree_->SetItemText(item, label);
    }
}

void MainFrame::updateStatusText() {
    std::size_t connected = 0, failed = 0;
    for (const auto& [host, conn] : connections_) {
        const ConnectionState st = conn->state();
        connected += st == ConnectionState::Connected;
        failed += st == ConnectionState::Failed;
    }
    wxString text = wxString::Format("%zu hosts in %zu groups", inventory_.hostCount(),
                                     inventory_.groupCount());
    const wxString dot = wxString::FromUTF8("  ·  ");
    if (connected) text += dot + wxString::Format("%zu connected", connected);
    if (failed) text += dot + wxString::Format("%zu failed", failed);
    if (agent_) {
        text += dot + (agent_->usingPrivate() ? "private agent" : agent_->hasSessionAgent() ? "session agent" : "no agent");
        if (agent_->serializingSigning()) text += ", one signature at a time";
    }
    SetStatusText(text);
}

std::vector<std::string> MainFrame::hostsUnder(const wxTreeItemId& item) const {
    std::vector<std::string> out;
    std::set<std::string> seen;
    std::vector<wxTreeItemId> stack = {item};
    while (!stack.empty()) {
        const wxTreeItemId cur = stack.back();
        stack.pop_back();
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(cur));
            data && data->isHost) {
            if (seen.insert(data->name).second) out.push_back(data->name);
            continue;
        }
        std::vector<wxTreeItemId> children;
        wxTreeItemIdValue cookie;
        for (auto c = tree_->GetFirstChild(cur, cookie); c.IsOk();
             c = tree_->GetNextChild(cur, cookie))
            children.push_back(c);
        stack.insert(stack.end(), children.rbegin(), children.rend());  // keep tree order
    }
    return out;
}

std::vector<std::string> MainFrame::selectedHosts() const {
    const wxTreeItemId sel = tree_->GetSelection();
    return sel.IsOk() ? hostsUnder(sel) : std::vector<std::string>{};
}

// ---------------------------------------------------------------- connections

ConnectionState MainFrame::stateOf(const std::string& host) const {
    const auto it = connections_.find(host);
    return it == connections_.end() ? ConnectionState::Disconnected : it->second->state();
}

void MainFrame::connectHost(const std::string& host, const std::string* password) {
    const ConnectionState st = stateOf(host);
    if (st == ConnectionState::Connecting || st == ConnectionState::Connected) {
        if (!password || elevated_.count(host)) return;
        endTerminals(host, "reconnecting as superuser");  // the old connection goes away
    }

    std::string error;
    BecomeOptions become;
    become.enabled = password != nullptr;
    auto argv = buildConnectCommand(host, inventory_.effectiveVars(host), &error, become);
    if (argv.empty()) {
        appendLog(host, "cannot connect: " + wxString::FromUTF8(error));
        return;
    }

    // Log the transport command without the (long) remote bootstrap script.
    wxString shown;
    for (std::size_t i = 0; i + 1 < argv.size(); ++i) shown += wxString::FromUTF8(argv[i]) + " ";
    if (password) shown += "(as superuser via sudo/su)";
    appendLog(host, shown.Trim());

    // Callbacks arrive on the connection's thread; hop to the GUI thread.
    ConnectionCallbacks cb;
    cb.onStateChanged = [this, host] { CallAfter([this, host] { onConnectionStateChanged(host); }); };
    cb.onLog = [this, host](const std::string& line) {
        CallAfter([this, host, line] { appendLog(host, wxString::FromUTF8(line)); });
    };

    // sudo/su may ask for more than the password, e.g. a one-time code.
    auto asking = std::make_shared<Connection*>(nullptr);
    cb.onPrompt = [this, host, asking](const std::string& prompt) {
        CallAfter([this, host, asking, prompt] {
            prompts_.push_back({host, prompt, asking});
            showNextPrompt();
        });
    };

    loggedState_.erase(host);
    auto& slot = connections_[host];
    const bool viaSsh = !sshConfigQueryCommand(argv).empty();
    slot = std::make_unique<Connection>(std::move(argv), std::move(cb));  // drops any old one
    // ssh has no terminal: security-key PINs and "touch your key" notices go
    // through magshell. Not for local connections, whose shells would inherit it.
    if (viaSsh) slot->setEnvironment(askpassEnvironment());
    *asking = slot.get();
    if (password) {
        elevated_.insert(host);
        slot->setElevation(*password);
    } else {
        elevated_.erase(host);
    }
    slot->start();
}

void MainFrame::endTerminals(const std::string& host, const std::string& why) {
    std::vector<std::uint64_t> ids;
    for (const auto& [id, t] : terminals_)
        if (t.host == host && t.running) ids.push_back(id);
    for (const auto id : ids) onTerminalExit(id, json{{"error", why}});
}

void MainFrame::disconnectHost(const std::string& host) {
    if (const auto it = connections_.find(host); it != connections_.end()) it->second->disconnect();
}

void MainFrame::showNextPrompt() {
    if (promptShowing_) return;
    while (!prompts_.empty()) {
        HostPrompt p = std::move(prompts_.front());
        prompts_.pop_front();
        // Only if the connection that asked is still the host's, and still waiting.
        const auto it = connections_.find(p.host);
        if (it == connections_.end() || it->second.get() != *p.connection ||
            it->second->state() != ConnectionState::Connecting)
            continue;
        Connection* conn = it->second.get();
        promptShowing_ = true;
        const wxString host = wxString::FromUTF8(p.host);
        const wxString prompt = wxString::FromUTF8(p.prompt);
        const wxString message = host + " asks, while becoming superuser:\n\n" + prompt;
        const wxString lower = prompt.Lower();
        // Codes are shown as typed; anything that looks secret is masked.
        const bool secret = lower.Contains("password") || lower.Contains("passphrase") || lower.Contains("pin");
        std::optional<std::string> answer;
        if (secret) {
            wxPasswordEntryDialog dlg(this, message, "magshell: " + host);
            if (dlg.ShowModal() == wxID_OK) answer = dlg.GetValue().utf8_string();
        } else {
            wxTextEntryDialog dlg(this, message, "magshell: " + host);
            if (dlg.ShowModal() == wxID_OK) answer = dlg.GetValue().Trim(true).Trim(false).utf8_string();
        }
        promptShowing_ = false;
        // The connection may have gone away while the dialog was open.
        const auto again = connections_.find(p.host);
        if (again != connections_.end() && again->second.get() == conn) {
            if (answer) conn->answerPrompt(*answer);
            else conn->cancelPrompt();
        }
        if (answer) std::fill(answer->begin(), answer->end(), '\0');
    }
}

void MainFrame::onConnectionStateChanged(const std::string& host) {
    const auto it = connections_.find(host);
    if (it == connections_.end()) return;
    const Connection& conn = *it->second;
    const ConnectionState st = conn.state();

    const auto logged = loggedState_.find(host);
    if (logged == loggedState_.end() || logged->second != st) {
        loggedState_[host] = st;
        switch (st) {
        case ConnectionState::Connecting: appendLog(host, "connecting..."); break;
        case ConnectionState::Connected:
            appendLog(host, "connected: " + describeInfo(conn.info()));
            break;
        case ConnectionState::Failed:
            appendLog(host, "failed: " + wxString::FromUTF8(conn.detail()));
            break;
        case ConnectionState::Disconnected: appendLog(host, "disconnected"); break;
        }
    }
    refreshHostItems(host);
    updateStatusText();
}

Connection* MainFrame::connectedConnection(const std::string& host) {
    const auto it = connections_.find(host);
    if (it == connections_.end() || it->second->state() != ConnectionState::Connected) return nullptr;
    return it->second.get();
}

void MainFrame::runCommand(const std::vector<std::string>& hosts) {
    std::vector<std::string> targets;
    for (const auto& h : hosts)
        if (stateOf(h) == ConnectionState::Connected) targets.push_back(h);
    if (targets.empty()) {
        wxMessageBox("None of the selected hosts are connected.", "Run Command",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }

    wxTextEntryDialog dlg(this,
                          wxString::Format("Command to run on %zu host(s), in a new tab:",
                                           targets.size()),
                          "Run Command", lastCommand_);
    if (dlg.ShowModal() != wxID_OK || dlg.GetValue().Trim().empty()) return;
    lastCommand_ = dlg.GetValue();
    openCommandTab(targets, lastCommand_.utf8_string());
}

void MainFrame::openCommandTab(const std::vector<std::string>& hosts, const std::string& command,
                               const wxString& title) {
    const std::uint64_t tabId = nextTab_++;
    CommandTab& tab = tabs_[tabId];

    auto* page = new wxSplitterWindow(notebook_, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                      wxSP_LIVE_UPDATE | wxSP_3D);
    page->SetMinimumPaneSize(FromDIP(80));
    page->SetSashGravity(0.0);
    tab.page = page;
    tab.hosts = new wxListView(page, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                               wxLC_REPORT | wxLC_SINGLE_SEL);
    tab.hosts->SetImageList(statusImages_.get(), wxIMAGE_LIST_SMALL);
    tab.hosts->AppendColumn("Host");
    tab.hosts->AppendColumn("Status");
    tab.book = new wxSimplebook(page);
    page->SplitVertically(tab.hosts, tab.book, FromDIP(200));

    tab.title = !title.empty() ? title : command.empty() ? wxString("shell") : wxString::FromUTF8(command);
    if (tab.title.length() > 32) tab.title = tab.title.Left(31) + wxString::FromUTF8("…");
    notebook_->AddPage(page, tab.title, true);

    for (const auto& host : hosts) startTerminal(tabId, host, command);
    tab.hosts->SetColumnWidth(0, wxLIST_AUTOSIZE);
    tab.hosts->SetColumnWidth(0, std::max(tab.hosts->GetColumnWidth(0), FromDIP(80)));
    tab.hosts->SetColumnWidth(1, FromDIP(90));
    // Just wide enough for both columns, up to a third of the tab.
    const int listWidth = tab.hosts->GetColumnWidth(0) + tab.hosts->GetColumnWidth(1) + FromDIP(8);
    page->SetSashPosition(std::min(listWidth, notebook_->GetClientSize().x / 3));

    tab.hosts->Bind(wxEVT_LIST_ITEM_SELECTED, [this, tabId](wxListEvent& e) {
        const auto it = tabs_.find(tabId);
        if (it == tabs_.end()) return;
        it->second.book->ChangeSelection(static_cast<size_t>(e.GetIndex()));
        focusCurrentTerminal();
    });
    if (!tab.terminals.empty()) tab.hosts->Select(0);
    updateTabTitle(tabId);
    focusCurrentTerminal();
}

void MainFrame::startTerminal(std::uint64_t tabId, const std::string& host,
                              const std::string& command) {
    CommandTab& ct = tabs_.at(tabId);
    const std::uint64_t id = nextTerminal_++;
    auto* view = new TerminalView(ct.book);
    ct.book->AddPage(view, wxString::FromUTF8(host));
    const long row = ct.hosts->InsertItem(ct.hosts->GetItemCount(), wxString::FromUTF8(host),
                                          StatusRunning);
    ct.hosts->SetItem(row, 1, "running");
    ct.terminals.push_back(id);

    TerminalTab& t = terminals_[id];
    t.host = host;
    t.tab = tabId;
    t.view = view;

    // Keystrokes and size changes go to the session on the host.
    view->onInput = [this, id](const std::string& bytes) {
        if (TerminalTab* t = findTerminal(id); t && t->running && t->session)
            if (Connection* c = connectedConnection(t->host)) c->ptyInput(t->session, bytes);
    };
    view->onShortcut = [this](const wxKeyEvent& e) { return handleShortcut(e); };
    view->onResize = [this, id](int rows, int cols) {
        if (TerminalTab* t = findTerminal(id); t && t->running && t->session)
            if (Connection* c = connectedConnection(t->host)) c->ptyResize(t->session, rows, cols);
    };

    // Output and exit arrive on the connection's thread; hop to the GUI thread.
    // Terminals are looked up by id, so events for a closed tab are simply dropped.
    PtyHandlers handlers;
    handlers.onOutput = [this, id](std::string bytes) {
        CallAfter([this, id, bytes = std::move(bytes)] {
            if (TerminalTab* t = findTerminal(id)) t->view->feed(bytes);
        });
    };
    handlers.onExit = [this, id](const json& exit) {
        CallAfter([this, id, exit] { onTerminalExit(id, exit); });
    };

    Connection* conn = connectedConnection(host);
    t.session = conn ? conn->openPty(command, view->rows(), view->cols(), std::move(handlers)) : 0;
    if (!t.session) {
        onTerminalExit(id, json{{"error", "not connected"}});
        return;
    }
    appendLog(host, "$ " + (command.empty() ? wxString("(login shell)") : wxString::FromUTF8(command)));
}

bool MainFrame::handleShortcut(const wxKeyEvent& event) {
    if (!event.RawControlDown() || !event.ShiftDown() || event.AltDown()) return false;
    int id;
    switch (event.GetKeyCode()) {
    case 'K': id = ID_Connect; break;
    case 'S': id = ID_ConnectSuperuser; break;
    case 'A': id = ID_ListKeys; break;
    case 'D': id = ID_Disconnect; break;
    case 'E': id = ID_RunCommand; break;
    case 'T': id = ID_OpenShell; break;
    case 'W': id = ID_CloseTab; break;
    case 'O': id = wxID_OPEN; break;
    case 'R': id = wxID_REFRESH; break;
    case WXK_PAGEDOWN: case WXK_NUMPAD_PAGEDOWN: id = ID_NextHost; break;
    case WXK_PAGEUP: case WXK_NUMPAD_PAGEUP: id = ID_PrevHost; break;
    default: return false;
    }
    // Run after the key event has finished: Close Tab destroys the terminal
    // whose key handler we're being called from.
    CallAfter([this, id] {
        wxCommandEvent cmd(wxEVT_MENU, id);
        cmd.SetEventObject(this);
        ProcessWindowEvent(cmd);
    });
    return true;
}

MainFrame::TerminalTab* MainFrame::findTerminal(std::uint64_t id) {
    const auto it = terminals_.find(id);
    return it == terminals_.end() ? nullptr : &it->second;
}

void MainFrame::onTerminalExit(std::uint64_t id, const json& exit) {
    TerminalTab* t = findTerminal(id);
    if (!t || !t->running) return;
    t->running = false;

    wxString status;
    if (exit.contains("error")) {
        status = "error: " + wxString::FromUTF8(exit.value("error", "?"));
        t->mark = "!";
    } else if (exit.contains("signal")) {
        status = wxString::Format("killed by signal %d", exit.value("signal", 0));
        t->mark = wxString::Format("sig %d", exit.value("signal", 0));
    } else {
        const int rc = exit.value("rc", -1);
        status = wxString::Format("exited with status %d", rc);
        t->mark = wxString::Format("%d", rc);
        t->ok = rc == 0;
    }
    t->view->feed("\r\n\x1b[7m[" + std::string(status.utf8_string()) + "]\x1b[0m\r\n");
    t->view->setInputEnabled(false);

    const auto tab = tabs_.find(t->tab);
    if (tab == tabs_.end()) return;
    appendLog(t->host, tab->second.title + ": " + status);
    const auto& ids = tab->second.terminals;
    const long row = static_cast<long>(std::find(ids.begin(), ids.end(), id) - ids.begin());
    if (row < static_cast<long>(ids.size())) {
        tab->second.hosts->SetItem(row, 1, exit.contains("error") ? status : wxString(
                                       exit.contains("signal") ? "signal " + t->mark.AfterFirst(' ')
                                                               : "exit " + t->mark));
        tab->second.hosts->SetItemImage(row, t->ok ? StatusOk : StatusFailed);
    }
    updateTabTitle(t->tab);
}

void MainFrame::updateTabTitle(std::uint64_t tabId) {
    const auto it = tabs_.find(tabId);
    if (it == tabs_.end()) return;
    const CommandTab& ct = it->second;
    std::size_t running = 0, failed = 0;
    for (const auto id : ct.terminals) {
        const TerminalTab& t = terminals_.at(id);
        if (t.running) ++running;
        else if (!t.ok) ++failed;
    }
    wxString title = ct.title;
    const std::size_t n = ct.terminals.size();
    if (n > 1) title += wxString::Format(" (%zu hosts)", n);
    if (running == 0 && n == 1) title += " [" + terminals_.at(ct.terminals[0]).mark + "]";
    else if (running == 0) title += failed ? wxString::Format(" [%zu failed]", failed) : wxString(" [ok]");
    const int index = notebook_->GetPageIndex(ct.page);
    if (index != wxNOT_FOUND) notebook_->SetPageText(static_cast<size_t>(index), title);
}

MainFrame::CommandTab* MainFrame::currentTab(std::uint64_t* id) {
    const int sel = notebook_->GetSelection();
    if (sel == wxNOT_FOUND) return nullptr;
    wxWindow* page = notebook_->GetPage(static_cast<size_t>(sel));
    for (auto& [tabId, tab] : tabs_)
        if (tab.page == page) {
            if (id) *id = tabId;
            return &tab;
        }
    return nullptr;
}

void MainFrame::closeCommandTab(std::uint64_t tabId) {
    const auto it = tabs_.find(tabId);
    if (it == tabs_.end()) return;
    for (const auto id : it->second.terminals) {
        const TerminalTab& t = terminals_.at(id);
        // Like closing a terminal window: the remote program gets SIGHUP.
        if (t.running && t.session)
            if (Connection* c = connectedConnection(t.host)) c->ptyClose(t.session);
        terminals_.erase(id);
    }
    tabs_.erase(it);
}

void MainFrame::selectHostInTab(int delta) {
    CommandTab* tab = currentTab();
    if (!tab || tab->terminals.size() < 2) return;
    const long n = static_cast<long>(tab->terminals.size());
    long row = tab->hosts->GetFirstSelected();
    row = ((row < 0 ? 0 : row) + delta + n) % n;
    tab->hosts->Select(row);
    tab->hosts->Focus(row);
}

void MainFrame::focusCurrentTerminal() {
    // After the notebook has finished switching pages, or GTK moves focus again.
    CallAfter([this] {
        if (CommandTab* tab = currentTab())
            if (wxWindow* view = tab->book->GetCurrentPage()) view->SetFocus();
    });
}

void MainFrame::onNotebookPageClose(wxAuiNotebookEvent& event) {
    wxWindow* page = notebook_->GetPage(static_cast<size_t>(event.GetSelection()));
    for (const auto& [tabId, tab] : tabs_)
        if (tab.page == page) {
            closeCommandTab(tabId);
            break;
        }
    event.Skip();  // let the notebook delete the page
}

void MainFrame::onCloseTab(wxCommandEvent&) {
    std::uint64_t tabId;
    if (!currentTab(&tabId)) return;
    const int sel = notebook_->GetSelection();
    closeCommandTab(tabId);
    notebook_->DeletePage(static_cast<size_t>(sel));
    focusCurrentTerminal();
}

void MainFrame::onOpenShell(wxCommandEvent&) {
    std::vector<std::string> targets;
    for (const auto& h : selectedHosts())
        if (stateOf(h) == ConnectionState::Connected) targets.push_back(h);
    if (targets.empty()) {
        wxMessageBox("None of the selected hosts are connected.", "Open Shell",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }
    openCommandTab(targets, {});
}

void MainFrame::appendLog(const std::string& host, const wxString& text) {
    wxString body = text;
    while (body.EndsWith("\n")) body.RemoveLast();
    const wxString prefix = "[" + wxString::FromUTF8(host) + "] ";
    wxString out;
    for (const auto& line : wxSplit(body, '\n', '\0')) out += prefix + line + "\n";
    log_->AppendText(out);
}

// ---------------------------------------------------------------- events

void MainFrame::onOpen(wxCommandEvent&) {
    wxFileDialog dlg(this, "Open Ansible inventory",
                     wxString::FromUTF8(inventoryPath_.parent_path().string()), "",
                     "All files (*)|*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
    if (!settleUnsavedInventory("opening another inventory")) return;
    if (dlg.ShowModal() != wxID_OK) return;
    inventoryPath_ = std::filesystem::path(dlg.GetPath().utf8_string());
    loadInventory();
}

void MainFrame::onReload(wxCommandEvent&) {
    if (editor_.modified() &&
        wxMessageBox("Reloading discards the groups and hosts you added but haven't saved. Reload anyway?",
                     "Reload Inventory", wxYES_NO | wxNO_DEFAULT | wxICON_WARNING, this) != wxYES)
        return;
    loadInventory();
}

void MainFrame::onQuit(wxCommandEvent&) { Close(); }  // may be vetoed over unsaved changes

void MainFrame::onAbout(wxCommandEvent&) {
    wxAboutDialogInfo info;
    info.SetName("magshell");
    info.SetIcon(appIcons().GetIcon(wxSize(128, 128)));
    info.SetDescription("Browse hosts from an Ansible inventory and run commands on them.");
    info.SetCopyright("(C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>");
    info.SetLicence(
        "magshell is free software: you can redistribute it and/or modify it under the terms of the GNU "
        "General Public License as published by the Free Software Foundation, either version 3 of the "
        "License, or (at your option) any later version.\n\n"
        "magshell is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even "
        "the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General "
        "Public License for more details.\n\n"
        "You should have received a copy of the GNU General Public License along with magshell. If not, see "
        "<https://www.gnu.org/licenses/>.");
    wxAboutBox(info, this);
}

// ---------------------------------------------------------------- SSH audit

void MainFrame::openAuditDialog() {
    const std::vector<std::string> hosts = selectedHosts();
    std::vector<std::string> connected;
    for (const auto& h : hosts)
        if (stateOf(h) == ConnectionState::Connected) connected.push_back(h);
    if (connected.empty()) {
        wxMessageBox("None of the selected hosts are connected.", "SSH Algorithms",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);

    const std::uint64_t id = nextAuditDialog_++;
    auto* dlg = new SshAuditDialog(this, what, connected);
    auditDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { runAudit(id); };
    dlg->Show();
    runAudit(id);
}

SshAuditDialog* MainFrame::auditDialog(std::uint64_t dialogId) {
    const auto it = auditDialogs_.find(dialogId);
    if (it == auditDialogs_.end()) return nullptr;
    if (!it->second) {  // closed
        auditDialogs_.erase(it);
        return nullptr;
    }
    return it->second;
}

void MainFrame::runAudit(std::uint64_t dialogId) {
    SshAuditDialog* dlg = auditDialog(dialogId);
    if (!dlg) return;
    auto deliver = [this, dialogId](const std::string& host, SshAuditDialog::HostResult result) {
        if (!result.error.empty()) appendLog(host, "SSH algorithm check failed: " + wxString::FromUTF8(result.error));
        else appendLog(host, "SSH algorithms: " + wxString::FromUTF8(result.audit.summary()));
        if (SshAuditDialog* d = auditDialog(dialogId)) d->setResult(host, std::move(result));
    };

    for (const auto& host : dlg->hosts()) {
        // The client side: what this host's ssh command line would negotiate.
        std::string error;
        const auto connectArgv = buildConnectCommand(host, inventory_.effectiveVars(host), &error);
        const auto query = sshConfigQueryCommand(connectArgv);

        Connection* conn = connectedConnection(host);
        const bool sent = conn && conn->request({{"op", "ssh_kexinit"}}, [this, deliver, host, query](const json& reply) {
            // On the connection's thread: ssh -G is quick, and only this host waits.
            SshAuditDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.rfind("ValueError: ", 0) == 0) r.error.erase(0, 12);
            } else {
                const json res = reply.value("result", json::object());
                auto list = [&](const char* k) { return res.value(k, std::vector<std::string>{}); };
                SshAlgorithms server;
                server.kex = list("kex");
                server.hostKey = list("host_key");
                server.ciphers = list("ciphers_c2s");
                server.macs = list("macs_c2s");
                if (list("ciphers_s2c") != server.ciphers) server.ciphersS2C = list("ciphers_s2c");
                if (list("macs_s2c") != server.macs) server.macsS2C = list("macs_s2c");

                std::optional<SshAlgorithms> client;
                std::string clientError;
                int version = 0;
                if (query.empty()) {
                    clientError = "not reached through ssh";
                } else if (auto dump = captureCommand(query, std::chrono::seconds(10), &clientError)) {
                    client = parseSshConfigDump(*dump);
                    if (client->kex.empty()) {
                        client.reset();
                        clientError = "ssh -G printed no algorithms";
                    }
                    if (auto v = captureCommand({query.front(), "-V"}, std::chrono::seconds(10), nullptr))
                        version = parseOpenSshVersion(*v);
                }
                r.audit = auditSsh(std::move(server), std::move(client), version);
                r.audit.clientError = clientError;
                r.audit.banner = res.value("banner", "");
                const std::string address = res.value("address", "");
                r.audit.endpoint = (address.find(':') != std::string::npos ? "[" + address + "]" : address) +
                                   ":" + std::to_string(res.value("port", 0));
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) {
            SshAuditDialog::HostResult r;
            r.error = "not connected";
            deliver(host, std::move(r));
        }
    }
}

// ---------------------------------------------------------------- ssh-agent

void MainFrame::runSshAdd(const std::vector<std::string>& args, const wxString& what) {
    // ssh-add has no terminal here, so passphrases go through SSH_ASKPASS:
    // magshell itself, started in its askpass mode.
    wxExecuteEnv env;
    wxGetEnvMap(&env.env);
    for (const auto& [k, v] : askpassEnvironment()) env.env[wxString::FromUTF8(k)] = wxString::FromUTF8(v);
    env.cwd = wxGetHomeDir();

    std::vector<wxString> argv{"ssh-add"};
    for (const auto& a : args) argv.push_back(wxString::FromUTF8(a));
    std::vector<const wchar_t*> cargv;
    for (const auto& a : argv) cargv.push_back(a.wc_str());
    cargv.push_back(nullptr);

    auto* process = new wxProcess(this);
    process->Redirect();
    const bool list = !args.empty() && args.front() == "-l";
    const long pid = wxExecute(cargv.data(), wxEXEC_ASYNC, process, &env);
    if (pid <= 0) {
        delete process;
        appendLog("ssh-agent", "could not run ssh-add");
        return;
    }
    process->CloseOutput();  // no stdin: ssh-add must use the askpass
    sshAdds_[pid] = {process, what, list};
    if (!list) appendLog("ssh-agent", (args.front() == "-e" ? "removing " : "adding ") + what + "...");
}

void MainFrame::openAgentKeysDialog() {
    const std::string sshDir = (wxGetHomeDir() + "/.ssh").utf8_string();
    std::string agentError;
    auto agentKeys = listAgentIdentities(agent_->socketPath(), &agentError);
    // The helper reads ~/.ssh, so magshell needn't be allowed to.
    std::string scanError;
    auto scan = runKeysHelper({}, &scanError);
    if (!scan) appendLog("ssh-agent", "could not list the keys in ~/.ssh: " + wxString::FromUTF8(scanError));
    // PKCS#11 modules: the ones ticked last time come ticked again.
    std::vector<std::string> remembered;
    wxConfigBase* config = wxConfigBase::Get();
    if (config) {
        for (const auto& m : wxSplit(config->Read("/agent/pkcs11Modules", ""), '\n'))
            if (!m.empty()) remembered.push_back(m.utf8_string());
        if (const wxString old = config->Read("/agent/pkcs11Provider", ""); remembered.empty() && !old.empty())
            remembered.push_back(old.utf8_string());  // remembered by the earlier PKCS#11 dialog
    }
    AgentKeysDialog dlg(this, sshDir, scan ? std::move(scan->privateKeys) : std::vector<LocalPrivateKey>{}, scanError,
                        std::move(agentKeys), agentError, findPkcs11Providers(), remembered);
    if (dlg.ShowModal() != wxID_OK) return;
    const auto paths = dlg.selectedPaths();
    const auto modules = dlg.selectedModules();
    if (config) {
        wxString list;
        for (const auto& m : modules) list += (list.empty() ? "" : "\n") + wxString::FromUTF8(m);
        config->Write("/agent/pkcs11Modules", list);
        config->Flush();
    }
    // One at a time, so passphrase and PIN prompts don't overlap.
    if (!paths.empty())
        queueSshAdd(paths, paths.size() == 1 ? wxString::FromUTF8(std::filesystem::path(paths[0]).filename().string())
                                             : wxString::Format("%zu keys", paths.size()));
    for (const auto& m : modules) queueSshAdd({"-s", m}, wxString::FromUTF8(m));
}

void MainFrame::queueSshAdd(const std::vector<std::string>& args, const wxString& what) {
    sshAddQueue_.push_back({args, what});
    for (const auto& [pid, run] : sshAdds_)
        if (!run.list) return;  // one is running; this starts when it ends
    auto next = std::move(sshAddQueue_.front());
    sshAddQueue_.pop_front();
    runSshAdd(next.first, next.second);
}

void MainFrame::choosePkcs11Provider(bool add) {
    // The last provider used is remembered (in magshell's config file).
    wxConfigBase* config = wxConfigBase::Get();
    std::string last = config ? config->Read("/agent/pkcs11Provider", "").utf8_string() : std::string();
    if (config)
        if (const wxString list = config->Read("/agent/pkcs11Modules", ""); !list.empty())
            last = wxSplit(list, '\n')[0].utf8_string();
    Pkcs11Dialog dlg(this, add, findPkcs11Providers(), last);
    if (dlg.ShowModal() != wxID_OK) return;
    const std::string provider = dlg.provider();
    if (provider.empty()) return;
    if (config) {
        config->Write("/agent/pkcs11Provider", wxString::FromUTF8(provider));
        config->Flush();
    }
    runSshAdd({add ? "-s" : "-e", provider}, wxString::FromUTF8(provider));
}

void MainFrame::onStartPrivateAgent(wxCommandEvent&) {
    if (wxMessageBox("magshell will start its own ssh-agent and use it for new connections until it exits or "
                     "you return to the session's agent.\n\n"
                     "The new agent starts empty: keys in the session's agent aren't copied. Hosts that are "
                     "already connected stay connected.",
                     "Start a Private Agent", wxOK | wxCANCEL | wxICON_INFORMATION, this) != wxOK)
        return;
    std::string error;
    if (!agent_->startPrivate(&error)) {
        appendLog("ssh-agent", "could not start a private agent: " + wxString::FromUTF8(error));
        wxMessageBox("Could not start a private agent:\n\n" + wxString::FromUTF8(error), "Start a Private Agent",
                     wxOK | wxICON_ERROR, this);
        return;
    }
    appendLog("ssh-agent", "switched to a private agent; new connections use it");
    updateStatusText();
    openAgentKeysDialog();
}

void MainFrame::onReturnToSessionAgent(wxCommandEvent&) {
    const AgentStatus st = probeAgent(agent_->socketPath());
    if (st.reachable && st.keys > 0 &&
        wxMessageBox(wxString::Format("The private agent holds %d %s, which will be forgotten. Return to the "
                                      "session's agent?",
                                      st.keys, st.keys == 1 ? "key" : "keys"),
                     "Return to the Session's Agent", wxYES_NO | wxNO_DEFAULT | wxICON_QUESTION, this) != wxYES)
        return;
    std::string error;
    if (!agent_->returnToSession(&error)) {
        appendLog("ssh-agent", "could not return to the session's agent: " + wxString::FromUTF8(error));
        return;
    }
    const AgentStatus back = probeAgent(agent_->socketPath());
    appendLog("ssh-agent", back.reachable ? wxString::Format("back to the session's agent (%d %s)", back.keys,
                                                             back.keys == 1 ? "key" : "keys")
                                          : "back to the session's agent, which isn't answering: " +
                                                wxString::FromUTF8(back.error));
    updateStatusText();
}

void MainFrame::onSshAddEnded(wxProcessEvent& event) {
    const auto it = sshAdds_.find(event.GetPid());
    if (it == sshAdds_.end()) {
        event.Skip();
        return;
    }
    const SshAddRun run = it->second;
    sshAdds_.erase(it);
    // The next queued ssh-add, once this one has finished.
    if (!run.list && !sshAddQueue_.empty())
        CallAfter([this] {
            if (sshAddQueue_.empty()) return;
            auto next = std::move(sshAddQueue_.front());
            sshAddQueue_.pop_front();
            runSshAdd(next.first, next.second);
        });
    wxProcess* process = run.process;  // handled here, so ours to delete

    wxString output;
    for (wxInputStream* in : {process->GetInputStream(), process->GetErrorStream()}) {
        if (!in) continue;
        wxStringOutputStream out;
        in->Read(out);
        output += out.GetString();
    }
    delete process;
    output.Trim();

    const int status = event.GetExitCode();
    if (run.list) {
        // ssh-add -l: 0 keys listed, 1 no keys, 2 no agent
        if (status == 1) appendLog("ssh-agent", "the agent holds no keys");
        else if (!output.empty()) appendLog("ssh-agent", output);
        return;
    }
    if (!output.empty()) appendLog("ssh-agent", output);
    if (status != 0 && output.empty())
        appendLog("ssh-agent", wxString::Format("ssh-add failed for %s (status %d)", run.what, status));
    const char* sock = std::getenv("SSH_AUTH_SOCK");
    if (const AgentStatus st = probeAgent(sock ? sock : ""); st.reachable)
        appendLog("ssh-agent", wxString::Format("the agent now holds %d %s", st.keys, st.keys == 1 ? "key" : "keys"));
}

void MainFrame::onListKeys(wxCommandEvent&) { openKeysDialog(false); }

void MainFrame::openKeysDialog(bool add) {
    const std::vector<std::string> hosts = selectedHosts();
    std::size_t connected = 0;
    for (const auto& h : hosts) connected += stateOf(h) == ConnectionState::Connected;
    if (connected == 0) {
        wxMessageBox("None of the selected hosts are connected.", "Authorized Keys",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }

    // Named after the selected tree item: a host or a group.
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);

    const std::uint64_t id = nextKeyDialog_++;
    auto* dlg = new KeysDialog(this, what, hosts);
    keyDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readKeys(id); };
    dlg->onAppend = [this, id](const std::vector<KeysDialog::Append>& edits) { appendKeys(id, edits); };
    if (add) dlg->addKeyWhenLoaded();
    dlg->onCommentOut = [this, id](const std::vector<KeysDialog::CommentOut>& edits) {
        commentOutKeys(id, edits);
    };
    dlg->Show();
    readKeys(id);
}

void MainFrame::openGlusterDialog() {
    std::vector<std::string> hosts;
    for (const auto& h : selectedHosts())
        if (stateOf(h) == ConnectionState::Connected) hosts.push_back(h);
    if (hosts.empty()) {
        wxMessageBox("None of the selected hosts are connected.", "GlusterFS", wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);
    const std::uint64_t id = nextKeyDialog_++;
    // Only the connected hosts: the view is joined across them.
    auto* dlg = new GlusterDialog(this, what, hosts);
    glusterDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readGluster(id); };
    dlg->onInvestigate = [this, dlg](const std::string& volume, const std::string& path,
                                     const std::vector<std::string>& hosts, const std::vector<std::string>& order,
                                     const std::vector<ClientMount>& mounts) {
        const std::uint64_t bid = nextKeyDialog_++;
        auto* b = new BrickInspectDialog(dlg, volume, path, hosts, order, mounts);
        brickDialogs_[bid] = b;
        b->onCopy = [this, b](const BrickCopyPlan& plan) {
            appendLog(plan.destHost, wxString::FromUTF8("copying " + plan.sourceName + plan.entry + " into " +
                                                        plan.mount + "/" + plan.name));
            auto* c = new BrickCopyDialog(b, plan, [this](const std::string& host) { return connectedConnection(host); });
            c->Show();
            c->start();
        };
        b->onRefresh = [this, bid, volume, path] { readBricks(bid, volume, path); };
        b->Show();
        readBricks(bid, volume, path);
    };
    dlg->Show();
    readGluster(id);
}

void MainFrame::readGluster(std::uint64_t dialogId) {
    const auto it = glusterDialogs_.find(dialogId);
    if (it == glusterDialogs_.end()) return;
    GlusterDialog* dlg = it->second;
    if (!dlg) {
        glusterDialogs_.erase(it);
        return;
    }
    auto deliver = [this, dialogId](const std::string& host, GlusterDialog::HostResult r) {
        const auto d = glusterDialogs_.find(dialogId);
        if (d != glusterDialogs_.end() && d->second) d->second->setResult(host, std::move(r));
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, {"not connected", {}});
            continue;
        }
        const bool sent = conn->request({{"op", "glusterfs"}}, [this, host, deliver](const json& reply) {
            GlusterDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.find("unknown op") != std::string::npos)
                    r.error = "the host's agent is older than this magshell: reconnect it";
            } else {
                r.result = reply.value("result", json::object());
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) deliver(host, {"the connection is closing", {}});
    }
}

void MainFrame::readBricks(std::uint64_t dialogId, const std::string& volume, const std::string& path) {
    const auto it = brickDialogs_.find(dialogId);
    if (it == brickDialogs_.end()) return;
    BrickInspectDialog* dlg = it->second;
    if (!dlg) {
        brickDialogs_.erase(it);
        return;
    }
    auto deliver = [this, dialogId](const std::string& host, const std::string& error, json result) {
        const auto d = brickDialogs_.find(dialogId);
        if (d != brickDialogs_.end() && d->second) d->second->setResult(host, error, result);
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, "not connected", {});
            continue;
        }
        const bool sent = conn->request({{"op", "gluster_inspect"}, {"volume", volume}, {"path", path}},
                                        [this, host, deliver](const json& reply) {
            std::string error;
            json result;
            if (!reply.value("ok", false)) {
                error = reply.value("error", "request failed");
                if (error.rfind("ValueError: ", 0) == 0) error.erase(0, 12);
                if (error.find("unknown op") != std::string::npos)
                    error = "the host's agent is older than this magshell: reconnect it";
            } else {
                result = reply.value("result", json::object());
            }
            CallAfter([deliver, host, error, result]() { deliver(host, error, result); });
        });
        if (!sent) deliver(host, "the connection is closing", {});
    }
}

void MainFrame::openNetworkDialog() {
    const std::vector<std::string> hosts = selectedHosts();
    std::size_t connected = 0;
    for (const auto& h : hosts) connected += stateOf(h) == ConnectionState::Connected;
    if (connected == 0) {
        wxMessageBox("None of the selected hosts are connected.", "Network", wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);
    const std::uint64_t id = nextKeyDialog_++;
    auto* dlg = new NetworkDialog(this, what, hosts);
    networkDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readNetwork(id); };
    dlg->Show();
    readNetwork(id);
}

void MainFrame::readNetwork(std::uint64_t dialogId) {
    const auto it = networkDialogs_.find(dialogId);
    if (it == networkDialogs_.end()) return;
    NetworkDialog* dlg = it->second;
    if (!dlg) {
        networkDialogs_.erase(it);
        return;
    }
    auto deliver = [this, dialogId](const std::string& host, NetworkDialog::HostResult r) {
        const auto d = networkDialogs_.find(dialogId);
        if (d != networkDialogs_.end() && d->second) d->second->setResult(host, std::move(r));
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, {"not connected", {}, ""});
            continue;
        }
        const bool sent = conn->request({{"op", "network"}}, [this, host, deliver](const json& reply) {
            NetworkDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.find("unknown op") != std::string::npos)
                    r.error = "the host's agent is older than this magshell: reconnect it";
            } else {
                try {
                    const json res = reply.value("result", json::object());
                    r.system = res.value("system", "");
                    r.report = buildNetworkReport(res);
                } catch (const std::exception& e) {
                    r.error = std::string("unexpected reply: ") + e.what();
                }
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) deliver(host, {"the connection is closing", {}, ""});
    }
}

void MainFrame::openContainersDialog() {
    const std::vector<std::string> hosts = selectedHosts();
    std::size_t connected = 0;
    for (const auto& h : hosts) connected += stateOf(h) == ConnectionState::Connected;
    if (connected == 0) {
        wxMessageBox("None of the selected hosts are connected.", "Containers", wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);
    const std::uint64_t id = nextKeyDialog_++;
    auto* dlg = new ContainersDialog(this, what, hosts);
    containerDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readContainers(id); };
    // In a terminal tab on the host, like Run Command.
    auto open = [this](const std::string& host, const std::optional<std::string>& command, const wxString& title) {
        if (!command) return;
        if (stateOf(host) != ConnectionState::Connected) {
            wxMessageBox(wxString::FromUTF8(host) + " is no longer connected.", "Containers",
                         wxOK | wxICON_INFORMATION, this);
            return;
        }
        appendLog(host, wxString::FromUTF8(*command));
        openCommandTab({host}, *command, title);
    };
    dlg->onShell = [open](const std::string& host, const ContainerInfo& c) {
        open(host, containerShellCommand(c), wxString::FromUTF8(c.name + " (shell)"));
    };
    dlg->onLogs = [open](const std::string& host, const ContainerInfo& c) {
        open(host, containerLogsCommand(c), wxString::FromUTF8(c.name + " (logs)"));
    };
    dlg->Show();
    readContainers(id);
}

void MainFrame::readContainers(std::uint64_t dialogId) {
    const auto it = containerDialogs_.find(dialogId);
    if (it == containerDialogs_.end()) return;
    ContainersDialog* dlg = it->second;
    if (!dlg) {
        containerDialogs_.erase(it);
        return;
    }
    auto deliver = [this, dialogId](const std::string& host, ContainersDialog::HostResult r) {
        const auto d = containerDialogs_.find(dialogId);
        if (d != containerDialogs_.end() && d->second) d->second->setResult(host, std::move(r));
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, {"not connected", {}});
            continue;
        }
        const bool sent = conn->request({{"op", "containers"}}, [this, host, deliver](const json& reply) {
            ContainersDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.find("unknown op") != std::string::npos)
                    r.error = "the host's agent is older than this magshell: reconnect it";
            } else {
                try {
                    r.containers = parseContainers(reply.value("result", json::object()));
                } catch (const std::exception& e) {
                    r.error = std::string("unexpected reply: ") + e.what();
                }
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) deliver(host, {"the connection is closing", {}});
    }
}

void MainFrame::openStorageDialog() {
    const std::vector<std::string> hosts = selectedHosts();
    std::size_t connected = 0;
    for (const auto& h : hosts) connected += stateOf(h) == ConnectionState::Connected;
    if (connected == 0) {
        wxMessageBox("None of the selected hosts are connected.", "Storage", wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);
    const std::uint64_t id = nextKeyDialog_++;
    auto* dlg = new StorageDialog(this, what, hosts);
    storageDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readStorage(id); };
    dlg->Show();
    readStorage(id);
}

void MainFrame::readStorage(std::uint64_t dialogId) {
    const auto it = storageDialogs_.find(dialogId);
    if (it == storageDialogs_.end()) return;
    StorageDialog* dlg = it->second;
    if (!dlg) {
        storageDialogs_.erase(it);
        return;
    }
    auto deliver = [this, dialogId](const std::string& host, StorageDialog::HostResult r) {
        const auto d = storageDialogs_.find(dialogId);
        if (d != storageDialogs_.end() && d->second) d->second->setResult(host, std::move(r));
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, {"not connected", {}, ""});
            continue;
        }
        const bool sent = conn->request({{"op", "storage"}}, [this, host, deliver](const json& reply) {
            // On the connection's thread: build the tree here, hand it over on the GUI thread.
            StorageDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.find("unknown op") != std::string::npos)
                    r.error = "the host's agent is older than this magshell: reconnect it";
            } else {
                try {
                    const json res = reply.value("result", json::object());
                    r.system = res.value("system", "");
                    r.report = buildStorageReport(res);
                } catch (const std::exception& e) {
                    r.error = std::string("unexpected reply: ") + e.what();
                }
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) deliver(host, {"the connection is closing", {}, ""});
    }
}

void MainFrame::openAccountsDialog() {
    const std::vector<std::string> hosts = selectedHosts();
    std::size_t elevated = 0;
    for (const auto& h : hosts) elevated += stateOf(h) == ConnectionState::Connected && elevated_.count(h);
    if (elevated == 0) {
        wxMessageBox("Auditing login accounts reads the password database, which needs a superuser connection.\n\n"
                     "None of the selected hosts are connected as superuser: use Connect as Superuser first.",
                     "Login Accounts", wxOK | wxICON_INFORMATION, this);
        return;
    }
    wxString what;
    if (const wxTreeItemId item = tree_->GetSelection(); item.IsOk())
        if (const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item)))
            what = wxString::FromUTF8(data->name);
    const std::uint64_t id = nextKeyDialog_++;
    auto* dlg = new AccountsDialog(this, what, hosts);
    accountDialogs_[id] = dlg;
    dlg->onRefresh = [this, id] { readAccounts(id); };
    dlg->Show();
    readAccounts(id);
}

void MainFrame::readAccounts(std::uint64_t dialogId) {
    const auto it = accountDialogs_.find(dialogId);
    if (it == accountDialogs_.end()) return;
    AccountsDialog* dlg = it->second;
    if (!dlg) {
        accountDialogs_.erase(it);
        return;
    }
    // Delivered on the GUI thread, if the dialog is still open.
    auto deliver = [this, dialogId](const std::string& host, AccountsDialog::HostResult r) {
        const auto d = accountDialogs_.find(dialogId);
        if (d != accountDialogs_.end() && d->second) d->second->setResult(host, std::move(r));
    };
    for (const auto& host : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (!conn) {
            deliver(host, {"not connected", {}, true});
            continue;
        }
        if (!elevated_.count(host)) {
            deliver(host, {"connected as a normal user: connect as superuser to audit its accounts", {}, true});
            continue;
        }
        const bool sent = conn->request({{"op", "accounts_audit"}}, [this, host, deliver](const json& reply) {
            // On the connection's thread: parse here, hand over on the GUI thread.
            AccountsDialog::HostResult r;
            if (!reply.value("ok", false)) {
                r.error = reply.value("error", "request failed");
                if (r.error.rfind("ValueError: ", 0) == 0) r.error.erase(0, 12);
                if (r.error.find("unknown op") != std::string::npos)
                    r.error = "the host's agent is older than this magshell: reconnect it";
            } else {
                try {
                    r.accounts = parseHostAccounts(reply.value("result", json::object()));
                } catch (const std::exception& e) {
                    r.error = std::string("unexpected reply: ") + e.what();
                }
            }
            CallAfter([deliver, host, r = std::move(r)]() mutable { deliver(host, std::move(r)); });
        });
        if (!sent) deliver(host, {"the connection is closing", {}});
    }
}

KeysDialog* MainFrame::keyDialog(std::uint64_t dialogId) {
    const auto it = keyDialogs_.find(dialogId);
    if (it == keyDialogs_.end()) return nullptr;
    if (!it->second) {  // closed
        keyDialogs_.erase(it);
        keyTargets_.erase(dialogId);
        return nullptr;
    }
    return it->second;
}

MainFrame::KeyTarget MainFrame::keyTarget(std::uint64_t dialogId, const std::string& entry) const {
    if (const auto d = keyTargets_.find(dialogId); d != keyTargets_.end())
        if (const auto t = d->second.find(entry); t != d->second.end()) return t->second;
    return {entry, {}, {}};
}

void MainFrame::readKeys(std::uint64_t dialogId, const std::vector<std::string>* only) {
    KeysDialog* dlg = keyDialog(dialogId);
    if (!dlg) return;

    auto parse = [](const json& res, KeysDialog::HostResult& r) {
        r.user = res.value("user", "");
        r.path = res.value("path", "");
        r.exists = res.value("exists", false);
        r.sha256 = res.value("sha256", "");
        r.utf8 = res.value("utf8", true);
        r.file = parseAuthorizedKeys(res.value("content", ""));
    };
    // One entry per host: its login account. Delivered on the GUI thread, if
    // the dialog is still open.
    auto deliverHost = [this, dialogId](const std::string& host, KeysDialog::HostResult result) {
        KeysDialog* d = keyDialog(dialogId);
        if (!d) return;
        keyTargets_[dialogId][host] = {host, {}, {}};
        d->setAccounts(host, {host});
        d->setResult(host, std::move(result));
    };

    for (const auto& host : only ? *only : dlg->hosts()) {
        Connection* conn = connectedConnection(host);
        if (conn && elevated_.count(host)) {
            // As superuser: every account's files, one entry each ("alice@web1").
            struct Account {
                std::string entry;
                KeyTarget target;
                KeysDialog::HostResult result;
            };
            const bool sent = conn->request({{"op", "authorized_keys_all"}}, [this, dialogId, host, parse,
                                                                              deliverHost](const json& reply) {
                if (!reply.value("ok", false)) {
                    KeysDialog::HostResult r;
                    r.error = reply.value("error", "request failed");
                    if (r.error.rfind("ValueError: ", 0) == 0) r.error.erase(0, 12);
                    CallAfter([deliverHost, host, r = std::move(r)]() mutable { deliverHost(host, std::move(r)); });
                    return;
                }
                const json res = reply.value("result", json::object());
                std::vector<Account> accounts;
                std::set<std::string> used;
                for (const auto& a : res.value("accounts", json::array())) {
                    Account acc;
                    acc.target = {host, a.value("user", ""), a.value("path", "")};
                    acc.entry = acc.target.user + "@" + host;
                    // A second file of the same account (authorized_keys2, ...) gets its name added.
                    const std::string file = std::filesystem::path(acc.target.path).filename().string();
                    if (file != "authorized_keys" || used.count(acc.entry)) acc.entry += " (" + file + ")";
                    while (used.count(acc.entry)) acc.entry += "'";
                    used.insert(acc.entry);
                    acc.result.user = acc.target.user;  // also when the file can't be read
                    acc.result.path = acc.target.path;
                    if (a.contains("error")) acc.result.error = a.value("error", "");
                    else parse(a, acc.result);
                    accounts.push_back(std::move(acc));
                }
                std::string note = std::to_string(accounts.size()) + " key file" + (accounts.size() == 1 ? "" : "s") +
                                   " among " + std::to_string(res.value("users_checked", 0)) +
                                   " accounts (AuthorizedKeysFile from " + res.value("source", "?") + ")";
                if (const std::string cmd = res.value("keys_command", ""); !cmd.empty())
                    note += "; AuthorizedKeysCommand " + cmd + " may allow further keys, not shown";
                CallAfter([this, dialogId, host, note, accounts = std::move(accounts)]() mutable {
                    KeysDialog* d = keyDialog(dialogId);
                    if (!d) return;
                    appendLog(host, wxString::FromUTF8(note));
                    auto& targets = keyTargets_[dialogId];
                    for (auto it = targets.begin(); it != targets.end();)
                        it = it->second.host == host ? targets.erase(it) : std::next(it);
                    std::vector<std::string> entries;
                    for (const auto& a : accounts) {
                        entries.push_back(a.entry);
                        targets[a.entry] = a.target;
                    }
                    d->setAccounts(host, entries);
                    for (auto& a : accounts) d->setResult(a.entry, std::move(a.result));
                });
            });
            if (sent) continue;
        }
        const bool sent = conn && conn->request({{"op", "authorized_keys"}}, [this, host, parse,
                                                                             deliverHost](const json& reply) {
            // On the connection's thread: parse here, hand over on the GUI thread.
            KeysDialog::HostResult r;
            if (!reply.value("ok", false)) r.error = reply.value("error", "request failed");
            else parse(reply.value("result", json::object()), r);
            CallAfter([deliverHost, host, r = std::move(r)]() mutable { deliverHost(host, std::move(r)); });
        });
        if (!sent) {
            KeysDialog::HostResult r;
            r.error = "not connected";
            deliverHost(host, std::move(r));
        }
    }
}

void MainFrame::commentOutKeys(std::uint64_t dialogId,
                               const std::vector<KeysDialog::CommentOut>& edits) {
    const wxString prefix = "# disabled by magshell " + wxDateTime::Now().FormatISODate() + ": ";
    for (const auto& edit : edits) {
        json lines = json::array();
        for (const auto& [line, blob] : edit.lines) lines.push_back({{"line", line}, {"contains", blob}});
        sendKeyEdit(dialogId, edit.host,
                    {{"op", "authorized_keys_comment"}, {"expect_sha256", edit.sha256},
                     {"prefix", prefix.utf8_string()}, {"lines", lines}},
                    "remove", edit.description);
    }
}

void MainFrame::appendKeys(std::uint64_t dialogId, const std::vector<KeysDialog::Append>& edits) {
    for (const auto& edit : edits) {
        json keys = json::array();
        for (const auto& [text, blob] : edit.keys) keys.push_back({{"text", text}, {"material", blob}});
        sendKeyEdit(dialogId, edit.host,
                    {{"op", "authorized_keys_append"}, {"expect_sha256", edit.sha256}, {"keys", keys}},
                    "add", edit.description);
    }
}

void MainFrame::sendKeyEdit(std::uint64_t dialogId, const std::string& entry, const json& request,
                            const std::string& action, const std::string& what) {
    // The entry may be one account's file on a host read as superuser.
    const KeyTarget target = keyTarget(dialogId, entry);
    const std::string host = target.host;
    json req = request;
    if (!target.user.empty()) req["user"] = target.user;
    if (!target.path.empty()) req["path"] = target.path;
    // Logged and re-read on the GUI thread, so the dialog shows the result.
    auto done = [this, dialogId, host, entry, action, what](bool ok, const std::string& detail) {
        const wxString key = wxString::FromUTF8(what);
        if (ok)
            appendLog(host, (action == "add" ? "added key " + key + " to " : "commented out key " + key + " in ") +
                                wxString::FromUTF8(detail));
        else
            appendLog(host, "could not " + wxString::FromUTF8(action) + " key " + key + ": " +
                                wxString::FromUTF8(detail));
        if (!ok)
            if (KeysDialog* d = keyDialog(dialogId))
                wxMessageBox(wxString::FromUTF8(entry + ": " + detail),
                             action == "add" ? "Add Key" : "Remove Key", wxOK | wxICON_ERROR, d);
        const std::vector<std::string> only{host};
        readKeys(dialogId, &only);
    };
    Connection* conn = connectedConnection(host);
    const bool sent = conn && conn->request(req, [this, done](const json& reply) {
        const bool ok = reply.value("ok", false);
        std::string detail;
        if (ok) {
            const json res = reply.value("result", json::object());
            detail = res.value("path", "authorized_keys");
            if (res.value("created", false)) detail += " (created)";
            if (const int skipped = res.value("skipped", 0); skipped > 0)
                detail += " (" + std::to_string(skipped) + " already present, skipped)";
        } else {
            detail = reply.value("error", "failed");
            if (detail.rfind("ValueError: ", 0) == 0) detail.erase(0, 12);  // our own refusals
        }
        CallAfter([done, ok, detail] { done(ok, detail); });
    });
    if (!sent) done(false, "not connected");
}

void MainFrame::onConnect(wxCommandEvent&) {
    for (const auto& h : selectedHosts()) connectHost(h);
}

void MainFrame::onConnectSuperuser(wxCommandEvent&) {
    std::vector<std::string> hosts;
    for (const auto& h : selectedHosts()) {
        const ConnectionState st = stateOf(h);
        const bool busy = st == ConnectionState::Connecting || st == ConnectionState::Connected;
        if (!(busy && elevated_.count(h))) hosts.push_back(h);
    }
    if (hosts.empty()) {
        wxMessageBox("The selected hosts are already connected as superuser.", "Connect as Superuser",
                     wxOK | wxICON_INFORMATION, this);
        return;
    }

    wxString names;
    for (std::size_t i = 0; i < hosts.size() && i < 5; ++i)
        names += (i ? ", " : "") + wxString::FromUTF8(hosts[i]);
    if (hosts.size() > 5) names += wxString::Format(wxString::FromUTF8(" and %zu more"), hosts.size() - 5);
    wxPasswordEntryDialog dlg(
        this,
        wxString::Format("Password for %zu host(s): %s\n\n"
                         "Used for every host: your own password for sudo (Linux),\n"
                         "root's password for su (FreeBSD). Hosts connected as the\n"
                         "login user are reconnected; their terminals are closed.",
                         hosts.size(), names),
        "Connect as Superuser");
    if (dlg.ShowModal() != wxID_OK) return;
    std::string password = dlg.GetValue().utf8_string();
    dlg.SetValue(wxString());
    for (const auto& h : hosts) connectHost(h, &password);
    std::fill(password.begin(), password.end(), '\0');
}

void MainFrame::onDisconnect(wxCommandEvent&) {
    for (const auto& h : selectedHosts()) disconnectHost(h);
}

void MainFrame::onRunCommand(wxCommandEvent&) { runCommand(selectedHosts()); }

void MainFrame::onTreeActivated(wxTreeEvent& event) {
    const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(event.GetItem()));
    if (!data || !data->isHost) {
        event.Skip();  // groups: default expand/collapse
        return;
    }
    if (stateOf(data->name) == ConnectionState::Connected)
        runCommand({data->name});
    else
        connectHost(data->name);
}

void MainFrame::onTreeMenu(wxTreeEvent& event) {
    const wxTreeItemId item = event.GetItem();
    if (!item.IsOk()) return;
    tree_->SelectItem(item);
    const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(item));

    wxMenu menu;
    if (data && data->isHost) {
        const ConnectionState st = stateOf(data->name);
        const bool busy = st == ConnectionState::Connecting || st == ConnectionState::Connected;
        menu.Append(ID_Connect, "&Connect")->Enable(!busy);
        menu.Append(ID_ConnectSuperuser, "Connect as &Superuser...")
            ->Enable(!(busy && elevated_.count(data->name)));
        menu.Append(ID_Disconnect, "&Disconnect")->Enable(busy);
        menu.AppendSeparator();
        menu.Append(ID_RunCommand, "&Run Command...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_OpenShell, "Open &Shell")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_Storage, "Show St&orage...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_Containers, "Show Conta&iners...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_Network, "Show Net&work...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_Gluster, "Show Gluster&FS...")->Enable(st == ConnectionState::Connected);
        menu.AppendSeparator();
        menu.Append(ID_ListKeys, "List Authorized &Keys...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_AddKey, "&Add Key...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_AuditSsh, "Check SSH A&lgorithms...")->Enable(st == ConnectionState::Connected);
        menu.Append(ID_AuditAccounts, "Audit Login Acco&unts...")
            ->Enable(st == ConnectionState::Connected && elevated_.count(data->name));
        menu.AppendSeparator();
        menu.Append(ID_AddHost, "Add &Host to This Group...");
    } else {
        menu.Append(ID_Connect, "&Connect All");
        menu.Append(ID_ConnectSuperuser, "Connect All as &Superuser...");
        menu.Append(ID_Disconnect, "&Disconnect All");
        menu.AppendSeparator();
        menu.Append(ID_RunCommand, "&Run Command on Connected Hosts...");
        menu.Append(ID_OpenShell, "Open &Shells on Connected Hosts");
        menu.Append(ID_Storage, "Show St&orage of Connected Hosts...");
        menu.Append(ID_Containers, "Show Conta&iners on Connected Hosts...");
        menu.Append(ID_Network, "Show Net&work of Connected Hosts...");
        menu.Append(ID_Gluster, "Show Gluster&FS among Connected Hosts...");
        menu.AppendSeparator();
        menu.Append(ID_ListKeys, "List Authorized &Keys on Connected Hosts...");
        menu.Append(ID_AddKey, "&Add Key to Connected Hosts...");
        menu.Append(ID_AuditSsh, "Check SSH A&lgorithms on Connected Hosts...");
        menu.Append(ID_AuditAccounts, "Audit Login Acco&unts on Superuser Hosts...");
        menu.AppendSeparator();
        const bool ungrouped = data && data->name == "ungrouped";
        menu.Append(ID_AddHost, ungrouped ? "Add &Host..." : "Add &Host to Group...");
        menu.Append(ID_AddGroup, "Add Child &Group...")->Enable(!ungrouped);
    }
    PopupMenu(&menu);
}

void MainFrame::onTreeTooltip(wxTreeEvent& event) {
    const auto* data = dynamic_cast<ItemData*>(tree_->GetItemData(event.GetItem()));
    if (!data) return;

    wxString tip;
    if (data->isHost) {
        const ConnectionState st = stateOf(data->name);
        tip = wxString("state: ") + toString(st);
        if (const auto it = connections_.find(data->name); it != connections_.end()) {
            if (st == ConnectionState::Connected) {
                tip += "\n" + describeInfo(it->second->info());
                if (const wxString ping = describeLatency(it->second->latency()); !ping.empty())
                    tip += "\nping: " + ping;
            }
            else if (st == ConnectionState::Failed)
                tip += "\n" + wxString::FromUTF8(it->second->detail());
        }
        const VarMap vars = inventory_.effectiveVars(data->name);
        if (!vars.empty()) tip += "\n\n" + formatVars(vars);
    } else if (const Group* g = inventory_.group(data->name)) {
        tip = formatVars(g->vars);
    }
    if (!tip.empty()) event.SetToolTip(tip);
}

}  // namespace magshell
