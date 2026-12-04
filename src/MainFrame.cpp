#include "MainFrame.h"

#include <wx/aboutdlg.h>
#include <wx/artprov.h>
#include <wx/aui/auibook.h>
#include <wx/filedlg.h>
#include <wx/imaglist.h>
#include <wx/log.h>
#include <wx/menu.h>
#include <wx/msgdlg.h>
#include <wx/sizer.h>
#include <wx/splitter.h>
#include <wx/statusbr.h>
#include <wx/textctrl.h>
#include <wx/textdlg.h>
#include <wx/treebook.h>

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
};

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

MainFrame::MainFrame(std::filesystem::path inventoryPath)
    : wxFrame(nullptr, wxID_ANY, "magshell", wxDefaultPosition, wxSize(1280, 800)),
      inventoryPath_(std::move(inventoryPath)) {
    auto* fileMenu = new wxMenu;
    // Shortcuts use Ctrl+Shift so plain Ctrl/F-keys keep working inside terminals.
    fileMenu->Append(wxID_OPEN, "&Open Inventory...\tCtrl+Shift+O");
    fileMenu->Append(wxID_REFRESH, "&Reload Inventory\tCtrl+Shift+R");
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
    hostMenu->AppendSeparator();
    hostMenu->Append(ID_CloseTab, "Close &Tab\tCtrl+Shift+W");

    auto* helpMenu = new wxMenu;
    helpMenu->Append(wxID_ABOUT);

    auto* menuBar = new wxMenuBar;
    menuBar->Append(fileMenu, "&File");
    menuBar->Append(hostMenu, "&Host");
    menuBar->Append(helpMenu, "&Help");
    SetMenuBar(menuBar);
    CreateStatusBar();

    auto* splitter = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                          wxSP_LIVE_UPDATE | wxSP_3D);
    splitter->SetMinimumPaneSize(FromDIP(120));
    splitter->SetSashGravity(0.0);  // extra width goes to the terminals

    tree_ = new wxTreeCtrl(splitter, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxTR_DEFAULT_STYLE | wxTR_HIDE_ROOT);
    const wxSize iconSize = FromDIP(wxSize(16, 16));
    auto* images = new wxImageList(iconSize.x, iconSize.y);
    for (const auto& art : {wxART_FOLDER, wxART_NORMAL_FILE, wxART_GO_FORWARD, wxART_TICK_MARK,
                            wxART_CROSS_MARK})
        images->Add(wxArtProvider::GetBitmap(art, wxART_OTHER, iconSize));
    tree_->AssignImageList(images);

    // Hosts are listed down the left edge (readable, unlike rotated GTK side tabs)
    // so the terminals keep their full height; each host's page holds its terminal tabs.
    hostBook_ = new wxTreebook(splitter, wxID_ANY);
    auto* tabImages = new wxImageList(iconSize.x, iconSize.y);
    for (const auto& art : {wxART_REPORT_VIEW, wxART_NORMAL_FILE, wxART_GO_FORWARD,
                            wxART_TICK_MARK, wxART_CROSS_MARK})
        tabImages->Add(wxArtProvider::GetBitmap(art, wxART_OTHER, iconSize));
    hostBook_->AssignImageList(tabImages);  // same indices as Icon, IconGroup -> log
    log_ = new wxTextCtrl(hostBook_, wxID_ANY, "", wxDefaultPosition, wxDefaultSize,
                          wxTE_MULTILINE | wxTE_READONLY | wxTE_DONTWRAP | wxTE_RICH2);
    log_->SetFont(wxFont(wxFontInfo().Family(wxFONTFAMILY_TELETYPE)));
    hostBook_->AddPage(log_, "Log", true, IconGroup);

    splitter->SplitVertically(tree_, hostBook_, FromDIP(460));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(splitter, 1, wxEXPAND);
    SetSizer(sizer);

    Bind(wxEVT_MENU, &MainFrame::onOpen, this, wxID_OPEN);
    Bind(wxEVT_MENU, &MainFrame::onReload, this, wxID_REFRESH);
    Bind(wxEVT_MENU, &MainFrame::onQuit, this, wxID_EXIT);
    Bind(wxEVT_MENU, &MainFrame::onAbout, this, wxID_ABOUT);
    Bind(wxEVT_MENU, &MainFrame::onConnect, this, ID_Connect);
    Bind(wxEVT_MENU, &MainFrame::onConnectSuperuser, this, ID_ConnectSuperuser);
    Bind(wxEVT_MENU, &MainFrame::onDisconnect, this, ID_Disconnect);
    Bind(wxEVT_MENU, &MainFrame::onRunCommand, this, ID_RunCommand);
    Bind(wxEVT_MENU, &MainFrame::onOpenShell, this, ID_OpenShell);
    Bind(wxEVT_MENU, &MainFrame::onCloseTab, this, ID_CloseTab);
    hostBook_->Bind(wxEVT_TREEBOOK_PAGE_CHANGED, &MainFrame::onHostPageChanged, this);
    tree_->Bind(wxEVT_TREE_ITEM_ACTIVATED, &MainFrame::onTreeActivated, this);
    tree_->Bind(wxEVT_TREE_ITEM_MENU, &MainFrame::onTreeMenu, this);
    tree_->Bind(wxEVT_TREE_ITEM_GETTOOLTIP, &MainFrame::onTreeTooltip, this);

    loadInventory();
}

MainFrame::~MainFrame() {
    // Terminates every ssh process and joins its reader thread; their last
    // callbacks are queued on this (still alive) frame and dropped with it.
    connections_.clear();
    terminals_.clear();
}

// ---------------------------------------------------------------- inventory

void MainFrame::loadInventory() {
    inventory_ = Inventory{};
    const bool ok = inventory_.load(inventoryPath_);
    populateTree();

    const wxString path = wxString::FromUTF8(inventoryPath_.string());
    SetTitle(wxString::FromUTF8("magshell — ") + path);
    updateStatusText();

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

    loggedState_.erase(host);
    auto& slot = connections_[host];
    slot = std::make_unique<Connection>(std::move(argv), std::move(cb));  // drops any old one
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
    updateHostTab(host);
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
                          wxString::Format("Command to run on %zu host(s), each in its own terminal tab:",
                                           targets.size()),
                          "Run Command", lastCommand_);
    if (dlg.ShowModal() != wxID_OK || dlg.GetValue().Trim().empty()) return;
    lastCommand_ = dlg.GetValue();
    const std::string command = lastCommand_.utf8_string();
    for (const auto& host : targets) openTerminal(host, command);
}

void MainFrame::openTerminal(const std::string& host, const std::string& command) {
    Connection* conn = connectedConnection(host);
    if (!conn) {
        appendLog(host, "not connected");
        return;
    }

    const std::uint64_t id = nextTerminal_++;
    wxAuiNotebook* page = hostPage(host, true);
    auto* view = new TerminalView(page);
    wxString title = command.empty() ? wxString("shell") : wxString::FromUTF8(command);
    if (title.length() > 32) title = title.Left(31) + wxString::FromUTF8("…");

    TerminalTab& tab = terminals_[id];
    tab.host = host;
    tab.view = view;
    tab.title = title;
    page->AddPage(view, title, true);
    // Show this host's page; with several hosts the last one opened stays in front.
    hostBook_->ChangeSelection(static_cast<size_t>(hostBook_->FindPage(page)));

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
    // Tabs are looked up by id, so events for a closed tab are simply dropped.
    PtyHandlers handlers;
    handlers.onOutput = [this, id](std::string bytes) {
        CallAfter([this, id, bytes = std::move(bytes)] {
            if (TerminalTab* t = findTerminal(id)) t->view->feed(bytes);
        });
    };
    handlers.onExit = [this, id](const json& exit) {
        CallAfter([this, id, exit] { onTerminalExit(id, exit); });
    };

    tab.session = conn->openPty(command, view->rows(), view->cols(), std::move(handlers));
    if (!tab.session) {
        tab.running = false;
        view->feed("\x1b[7m[not connected]\x1b[0m\r\n");
        view->setInputEnabled(false);
        return;
    }
    appendLog(host, "$ " + (command.empty() ? wxString("(login shell)") : wxString::FromUTF8(command)));
    view->SetFocus();
}

bool MainFrame::handleShortcut(const wxKeyEvent& event) {
    if (!event.RawControlDown() || !event.ShiftDown() || event.AltDown()) return false;
    int id;
    switch (event.GetKeyCode()) {
    case 'K': id = ID_Connect; break;
    case 'S': id = ID_ConnectSuperuser; break;
    case 'D': id = ID_Disconnect; break;
    case 'E': id = ID_RunCommand; break;
    case 'T': id = ID_OpenShell; break;
    case 'W': id = ID_CloseTab; break;
    case 'O': id = wxID_OPEN; break;
    case 'R': id = wxID_REFRESH; break;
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

    wxString status, mark;
    if (exit.contains("error")) {
        status = "error: " + wxString::FromUTF8(exit.value("error", "?"));
        mark = "!";
    } else if (exit.contains("signal")) {
        status = wxString::Format("killed by signal %d", exit.value("signal", 0));
        mark = wxString::Format("sig %d", exit.value("signal", 0));
    } else {
        const int rc = exit.value("rc", -1);
        status = wxString::Format("exited with status %d", rc);
        mark = wxString::Format("%d", rc);
    }
    t->view->feed("\r\n\x1b[7m[" + std::string(status.utf8_string()) + "]\x1b[0m\r\n");
    t->view->setInputEnabled(false);
    appendLog(t->host, t->title + ": " + status);

    if (wxAuiNotebook* page = hostPage(t->host, false)) {
        const int index = page->GetPageIndex(t->view);
        if (index != wxNOT_FOUND) page->SetPageText(index, t->title + " [" + mark + "]");
    }
}

wxAuiNotebook* MainFrame::hostPage(const std::string& host, bool create) {
    if (const auto it = hostPages_.find(host); it != hostPages_.end()) return it->second;
    if (!create) return nullptr;

    auto* page = new wxAuiNotebook(hostBook_, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                   wxAUI_NB_DEFAULT_STYLE | wxAUI_NB_CLOSE_ON_ALL_TABS);
    page->Bind(wxEVT_AUINOTEBOOK_PAGE_CLOSE, &MainFrame::onTerminalPageClose, this);
    page->Bind(wxEVT_AUINOTEBOOK_PAGE_CLOSED, &MainFrame::onTerminalPageClosed, this);
    page->Bind(wxEVT_AUINOTEBOOK_PAGE_CHANGED, [this](wxAuiNotebookEvent& e) {
        focusCurrentTerminal();
        e.Skip();
    });
    // Host tabs are kept in name order after "Log".
    const auto it = hostPages_.emplace(host, page).first;
    const auto index = static_cast<size_t>(1 + std::distance(hostPages_.begin(), it));
    hostBook_->InsertPage(index, page, wxString::FromUTF8(host), false, iconFor(stateOf(host)));
    fitHostList();
    return page;
}

void MainFrame::fitHostList() {
    // The treebook sizes its list once; make it follow the longest host name.
    CallAfter([this] {
        hostBook_->GetTreeCtrl()->InvalidateBestSize();
        hostBook_->SendSizeEvent();
    });
}

void MainFrame::updateHostTab(const std::string& host) {
    wxAuiNotebook* page = hostPage(host, false);
    if (!page) return;
    const int index = hostBook_->FindPage(page);
    if (index != wxNOT_FOUND) hostBook_->SetPageImage(static_cast<size_t>(index), iconFor(stateOf(host)));
}

void MainFrame::removeHostPageIfEmpty(const std::string& host) {
    wxAuiNotebook* page = hostPage(host, false);
    if (!page || page->GetPageCount() > 0) return;
    hostPages_.erase(host);
    const int index = hostBook_->FindPage(page);
    if (index != wxNOT_FOUND) hostBook_->DeletePage(static_cast<size_t>(index));
    fitHostList();
}

void MainFrame::forgetTerminal(wxWindow* view) {
    for (auto it = terminals_.begin(); it != terminals_.end(); ++it) {
        if (it->second.view != view) continue;
        // Like closing a terminal window: the remote program gets SIGHUP.
        if (it->second.running && it->second.session)
            if (Connection* c = connectedConnection(it->second.host)) c->ptyClose(it->second.session);
        terminals_.erase(it);
        return;
    }
}

void MainFrame::focusCurrentTerminal() {
    // After the notebook has finished switching pages, or GTK moves focus again.
    CallAfter([this] {
        const int sel = hostBook_->GetSelection();
        if (sel == wxNOT_FOUND) return;
        auto* page = dynamic_cast<wxAuiNotebook*>(hostBook_->GetPage(static_cast<size_t>(sel)));
        if (!page) return;
        if (wxWindow* view = page->GetCurrentPage()) view->SetFocus();
    });
}

void MainFrame::onHostPageChanged(wxBookCtrlEvent& event) {
    focusCurrentTerminal();
    event.Skip();
}

void MainFrame::onTerminalPageClose(wxAuiNotebookEvent& event) {
    auto* page = static_cast<wxAuiNotebook*>(event.GetEventObject());
    forgetTerminal(page->GetPage(static_cast<size_t>(event.GetSelection())));
    event.Skip();  // let the notebook delete the page
}

void MainFrame::onTerminalPageClosed(wxAuiNotebookEvent& event) {
    // The host's last terminal is gone: drop its host tab too.
    auto* page = static_cast<wxAuiNotebook*>(event.GetEventObject());
    for (const auto& [host, p] : hostPages_)
        if (p == page) {
            CallAfter([this, host = host] { removeHostPageIfEmpty(host); });
            break;
        }
    event.Skip();
}

void MainFrame::onCloseTab(wxCommandEvent&) {
    const int sel = hostBook_->GetSelection();
    if (sel == wxNOT_FOUND) return;
    auto* page = dynamic_cast<wxAuiNotebook*>(hostBook_->GetPage(static_cast<size_t>(sel)));
    if (!page) return;  // the log
    const int index = page->GetSelection();
    if (index == wxNOT_FOUND) return;
    forgetTerminal(page->GetPage(static_cast<size_t>(index)));
    page->DeletePage(static_cast<size_t>(index));
    for (const auto& [host, p] : hostPages_)
        if (p == page) {
            const std::string h = host;
            removeHostPageIfEmpty(h);
            break;
        }
    focusCurrentTerminal();
}

void MainFrame::onOpenShell(wxCommandEvent&) {
    std::size_t opened = 0;
    for (const auto& h : selectedHosts())
        if (stateOf(h) == ConnectionState::Connected) openTerminal(h, {}), ++opened;
    if (!opened)
        wxMessageBox("None of the selected hosts are connected.", "Open Shell",
                     wxOK | wxICON_INFORMATION, this);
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
    if (dlg.ShowModal() != wxID_OK) return;
    inventoryPath_ = std::filesystem::path(dlg.GetPath().utf8_string());
    loadInventory();
}

void MainFrame::onReload(wxCommandEvent&) { loadInventory(); }

void MainFrame::onQuit(wxCommandEvent&) { Close(true); }

void MainFrame::onAbout(wxCommandEvent&) {
    wxAboutDialogInfo info;
    info.SetName("magshell");
    info.SetDescription("Browse hosts from an Ansible inventory and run commands on them.");
    wxAboutBox(info, this);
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
    } else {
        menu.Append(ID_Connect, "&Connect All");
        menu.Append(ID_ConnectSuperuser, "Connect All as &Superuser...");
        menu.Append(ID_Disconnect, "&Disconnect All");
        menu.AppendSeparator();
        menu.Append(ID_RunCommand, "&Run Command on Connected Hosts...");
        menu.Append(ID_OpenShell, "Open &Shells on Connected Hosts");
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
