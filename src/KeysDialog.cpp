// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "KeysDialog.h"

#include "KeyScan.h"

#include <algorithm>
#include <set>

#include <wx/button.h>
#include <wx/choicdlg.h>
#include <wx/choice.h>
#include <wx/checklst.h>
#include <wx/clipbrd.h>
#include <wx/dir.h>
#include <wx/filedlg.h>
#include <wx/ffile.h>
#include <wx/listctrl.h>
#include <wx/log.h>
#include <wx/msgdlg.h>
#include <wx/notebook.h>
#include <wx/sizer.h>
#include <wx/splitter.h>
#include <wx/stattext.h>
#include <wx/textctrl.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

wxString keyKind(const std::string& type, int bits) {
    wxString kind = u(sshKeyAlgorithm(type));
    if (bits > 0) kind += wxString::Format(" %d", bits);
    return kind;
}

}  // namespace

std::string KeysDialog::KeyRow::commonComment() const {
    std::map<std::string, int> counts;
    for (const auto& [host, keys] : onHost)
        for (const auto& k : keys) ++counts[k.comment];
    std::string best;
    int bestCount = -1;
    for (const auto& [comment, n] : counts)
        if (n > bestCount || (n == bestCount && best.empty())) best = comment, bestCount = n;
    return best;
}

std::size_t KeysDialog::KeyRow::commentCount() const {
    std::set<std::string> comments;
    for (const auto& [host, keys] : onHost)
        for (const auto& k : keys) comments.insert(k.comment);
    return comments.size();
}

KeysDialog::KeysDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "Authorized Keys: " + what, wxDefaultPosition,
               wxSize(1100, 640), wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      baseHosts_(hosts), hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) {
        results_[h] = std::nullopt;
        entriesOf_[h] = {h};
    }

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    top->Add(new wxStaticText(this, wxID_ANY, "&Host:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
    hostFilter_ = new wxChoice(this, wxID_ANY);
    top->Add(hostFilter_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    top->Add(new wxStaticText(this, wxID_ANY, "A&ccount:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
    accountFilter_ = new wxChoice(this, wxID_ANY);
    top->Add(accountFilter_, 0, wxALIGN_CENTER_VERTICAL);
    refillFilters();
    status_ = new wxStaticText(this, wxID_ANY, "");
    top->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 16);

    auto* split = new wxSplitterWindow(this, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                                       wxSP_LIVE_UPDATE | wxSP_3D);
    split->SetMinimumPaneSize(FromDIP(80));
    split->SetSashGravity(0.5);

    keys_ = new wxListView(split, wxID_ANY, wxDefaultPosition, wxDefaultSize,
                           wxLC_REPORT | wxLC_SINGLE_SEL);
    keys_->AppendColumn("Key", wxLIST_FORMAT_LEFT, FromDIP(110));
    keys_->AppendColumn("Fingerprint", wxLIST_FORMAT_LEFT, FromDIP(450));
    keys_->AppendColumn("Comment", wxLIST_FORMAT_LEFT, FromDIP(300));
    keys_->AppendColumn("Hosts", wxLIST_FORMAT_LEFT, FromDIP(90));

    auto* book = new wxNotebook(split, wxID_ANY);
    detail_ = new wxListView(book, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT);
    detail_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(170));
    detail_->AppendColumn("Has key", wxLIST_FORMAT_LEFT, FromDIP(120));
    detail_->AppendColumn("Comment there", wxLIST_FORMAT_LEFT, FromDIP(220));
    detail_->AppendColumn("Options", wxLIST_FORMAT_LEFT, FromDIP(200));
    detail_->AppendColumn("Line", wxLIST_FORMAT_RIGHT, FromDIP(50));
    detail_->AppendColumn("File", wxLIST_FORMAT_LEFT, FromDIP(260));
    book->AddPage(detail_, "Selected key on each host");
    problems_ = new wxListView(book, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT);
    problems_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(170));
    problems_->AppendColumn("Line", wxLIST_FORMAT_RIGHT, FromDIP(50));
    problems_->AppendColumn("Problem", wxLIST_FORMAT_LEFT, FromDIP(320));
    problems_->AppendColumn("Text", wxLIST_FORMAT_LEFT, FromDIP(480));
    book->AddPage(problems_, "Problems");
    split->SplitHorizontally(keys_, book);

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* copy = new wxButton(this, wxID_COPY, "&Copy Public Key");
    auto* add = new wxButton(this, wxID_ADD, "&Add Key...");
    add->SetToolTip("Paste or load public keys and add them to the hosts you choose");
    auto* spread = new wxButton(this, wxID_ANY, "Add to &Other Hosts...");
    spread->SetToolTip("Add the selected key to the hosts that don't have it");
    spreadButton_ = spread;
    auto* remove = new wxButton(this, wxID_REMOVE, "Re&move Key...");
    remove->SetToolTip("Comment out this key's lines in authorized_keys on the hosts you choose");
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    buttons->Add(add, 0, wxRIGHT, 6);
    buttons->Add(spread, 0, wxRIGHT, 6);
    buttons->Add(remove, 0, wxRIGHT, 18);
    buttons->Add(copy);
    buttons->AddStretchSpacer();
    buttons->Add(refresh, 0, wxRIGHT, 6);
    buttons->Add(new wxButton(this, wxID_CLOSE));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(top, 0, wxEXPAND | wxALL, 8);
    sizer->Add(split, 1, wxEXPAND | wxLEFT | wxRIGHT, 8);
    sizer->Add(buttons, 0, wxEXPAND | wxALL, 8);
    SetSizer(sizer);
    Layout();
    split->SetSashPosition(split->GetSize().y / 2);

    hostFilter_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { rebuild(); });
    accountFilter_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { rebuild(); });
    keys_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent&) { showDetail(); });
    keys_->Bind(wxEVT_LIST_ITEM_DESELECTED, [this](wxListEvent&) { showDetail(); });
    copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { copySelectedKey(); });
    remove->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { removeSelectedKey(); });
    add->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { addKeys({}); });
    spread->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        const KeyRow* key = selectedKey();
        if (!key || key->onHost.empty()) return;
        const AuthorizedKey& k = key->onHost.begin()->second.front();
        std::string line = k.type + " " + k.blob;
        if (const std::string c = key->commonComment(); !c.empty()) line += " " + c;
        addKeys(u(line));
    });
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });  // modeless
    SetEscapeId(wxID_CLOSE);

    rebuild();
}

void KeysDialog::setLoading() {
    for (auto& [host, result] : results_) result.reset();
    rebuild();
}

void KeysDialog::setLoading(const std::string& host) {
    const auto it = entriesOf_.find(host);
    for (const auto& entry : it != entriesOf_.end() ? it->second : std::vector<std::string>{host})
        if (const auto r = results_.find(entry); r != results_.end()) r->second.reset();
    rebuild();
}

void KeysDialog::setAccounts(const std::string& host, const std::vector<std::string>& entries) {
    std::vector<std::string>& old = entriesOf_[host];
    if (old.empty()) old = {host};
    if (old == entries) return;
    // The new entries take the place of the old ones in the list.
    std::vector<std::string> next;
    bool placed = false;
    for (const auto& e : hosts_) {
        if (std::find(old.begin(), old.end(), e) == old.end()) {
            next.push_back(e);
        } else if (!placed) {
            next.insert(next.end(), entries.begin(), entries.end());
            placed = true;
        }
    }
    if (!placed) next.insert(next.end(), entries.begin(), entries.end());
    for (const auto& e : old) results_.erase(e);
    for (const auto& e : entries) results_[e] = std::nullopt;
    old = entries;
    hosts_ = std::move(next);
    refillFilters();
    rebuild();
}

wxString KeysDialog::noun(std::size_t n) const {
    const bool accounts = std::any_of(hosts_.begin(), hosts_.end(),
                                      [](const std::string& e) { return e.find('@') != std::string::npos; });
    return accounts ? (n == 1 ? "account" : "accounts") : (n == 1 ? "host" : "hosts");
}

std::string KeysDialog::hostOf(const std::string& entry) const {
    for (const auto& [host, entries] : entriesOf_)
        if (std::find(entries.begin(), entries.end(), entry) != entries.end()) return host;
    return entry;
}

bool KeysDialog::shown(const std::string& entry) const {
    const int h = hostFilter_ ? hostFilter_->GetSelection() : 0;
    if (h > 0 && hostOf(entry) != baseHosts_[static_cast<std::size_t>(h - 1)]) return false;
    const int a = accountFilter_ ? accountFilter_->GetSelection() : 0;
    if (a > 0) {
        const auto it = results_.find(entry);
        if (it == results_.end() || !it->second || it->second->user != accountNames_[static_cast<std::size_t>(a - 1)])
            return false;
    }
    return true;
}

std::vector<std::string> KeysDialog::shownEntries() const {
    std::vector<std::string> out;
    for (const auto& e : hosts_)
        if (shown(e)) out.push_back(e);
    return out;
}

void KeysDialog::refillFilters() {
    // Hosts: as the dialog was opened.
    const wxString host = hostFilter_->GetSelection() > 0 ? hostFilter_->GetStringSelection() : wxString();
    hostFilter_->Clear();
    hostFilter_->Append(wxString::Format("all %zu host%s", baseHosts_.size(), baseHosts_.size() == 1 ? "" : "s"));
    int select = 0;
    for (const auto& h : baseHosts_) {
        const int i = hostFilter_->Append(u(h));
        if (u(h) == host) select = i;
    }
    hostFilter_->SetSelection(select);

    // Accounts: every user name read so far, on any host.
    std::set<std::string> names;
    for (const auto& [entry, result] : results_)
        if (result && !result->user.empty()) names.insert(result->user);
    const std::string account = accountFilter_->GetSelection() > 0
                                    ? accountNames_[static_cast<std::size_t>(accountFilter_->GetSelection() - 1)]
                                    : std::string();
    accountNames_.assign(names.begin(), names.end());
    // root first: it is usually the account of most interest
    if (const auto it = std::find(accountNames_.begin(), accountNames_.end(), "root"); it != accountNames_.end())
        std::rotate(accountNames_.begin(), it, it + 1);
    accountFilter_->Clear();
    accountFilter_->Append(wxString::Format("all %zu account%s", accountNames_.size(),
                                            accountNames_.size() == 1 ? "" : "s"));
    select = 0;
    for (const auto& n : accountNames_) {
        const int i = accountFilter_->Append(u(n));
        if (n == account) select = i;
    }
    // A chosen account that no longer exists stays chosen (shows nothing) until changed.
    if (!account.empty() && select == 0) {
        accountNames_.push_back(account);
        select = accountFilter_->Append(u(account));
    }
    accountFilter_->SetSelection(select);
    hostFilter_->InvalidateBestSize();
    accountFilter_->InvalidateBestSize();
    if (GetSizer()) Layout();

    // Column headers follow: hosts, or accounts once a host is listed by account.
    wxListItem col;
    col.SetMask(wxLIST_MASK_TEXT);
    const bool accounts = noun(2) == "accounts";
    if (keys_) {
        col.SetText(accounts ? "Accounts" : "Hosts");
        keys_->SetColumn(3, col);
    }
    for (wxListView* list : {detail_, problems_}) {
        if (!list) continue;
        col.SetText(accounts ? "Account" : "Host");
        list->SetColumn(0, col);
    }
    if (GetSizer()) Layout();
}

void KeysDialog::setResult(const std::string& host, HostResult result) {
    const auto it = results_.find(host);
    if (it == results_.end()) return;
    it->second = std::move(result);
    refillFilters();  // its account may be new
    rebuild();
    if (addWhenLoaded_ && !loading()) {
        addWhenLoaded_ = false;
        CallAfter([this] { addKeys({}); });
    }
}

bool KeysDialog::loading() const {
    for (const auto& [host, result] : results_)
        if (!result) return true;
    return false;
}

const KeysDialog::KeyRow* KeysDialog::selectedKey() const {
    const long sel = keys_->GetFirstSelected();
    if (sel < 0 || static_cast<std::size_t>(sel) >= shown_.size()) return nullptr;
    return &rows_[shown_[static_cast<std::size_t>(sel)]];
}

void KeysDialog::rebuild() {
    std::string selected;
    if (const KeyRow* k = selectedKey()) selected = k->identity;

    std::map<std::string, KeyRow> byIdentity;
    for (const auto& [host, result] : results_) {
        if (!result || !result->error.empty()) continue;
        for (const auto& key : result->file.keys) {
            KeyRow& row = byIdentity[key.identity()];
            if (row.identity.empty()) {
                row.identity = key.identity();
                row.type = key.type;
                row.material = key.material;
                row.fingerprint = sshFingerprint(key.material);
                row.bits = sshKeyBits(key.type, key.material);
            }
            row.onHost[host].push_back(key);
        }
    }
    rows_.clear();
    for (auto& [id, row] : byIdentity) rows_.push_back(std::move(row));
    // Most widespread keys first, then by comment.
    std::sort(rows_.begin(), rows_.end(), [](const KeyRow& a, const KeyRow& b) {
        if (a.onHost.size() != b.onHost.size()) return a.onHost.size() > b.onHost.size();
        return a.commonComment() < b.commonComment();
    });

    // Counts and the list follow the Host and Account filters.
    const std::vector<std::string> visible = shownEntries();
    std::size_t readable = 0;
    for (const auto& e : visible)
        if (const auto& r = results_.at(e); r && r->error.empty()) ++readable;

    keys_->Freeze();
    keys_->DeleteAllItems();
    shown_.clear();
    long reselect = -1;
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        const KeyRow& row = rows_[i];
        std::size_t on = 0;
        for (const auto& e : visible) on += row.onHost.count(e);
        if (on == 0) continue;
        const long item = keys_->InsertItem(keys_->GetItemCount(), keyKind(row.type, row.bits));
        keys_->SetItem(item, 1, u(row.fingerprint));
        wxString comment = u(row.commonComment());
        if (const std::size_t n = row.commentCount(); n > 1)
            comment += wxString::Format("  (+%zu other comment%s)", n - 1, n > 2 ? "s" : "");
        keys_->SetItem(item, 2, comment);
        keys_->SetItem(item, 3, wxString::Format("%zu of %zu", on, readable));
        shown_.push_back(i);
        if (row.identity == selected) reselect = item;
    }
    if (reselect >= 0) keys_->Select(reselect);
    keys_->Thaw();

    problems_->Freeze();
    problems_->DeleteAllItems();
    for (const auto& host : visible) {
        const auto& result = results_[host];
        if (!result) continue;
        if (!result->error.empty()) {
            const long item = problems_->InsertItem(problems_->GetItemCount(), u(host));
            problems_->SetItem(item, 2, "cannot read: " + u(result->error));
            continue;
        }
        for (const auto& bad : result->file.invalid) {
            const long item = problems_->InsertItem(problems_->GetItemCount(), u(host));
            problems_->SetItem(item, 1, wxString::Format("%d", bad.line));
            problems_->SetItem(item, 2, u(bad.error));
            problems_->SetItem(item, 3, u(bad.text));
        }
        for (const auto& row : rows_)
            if (const auto it = row.onHost.find(host); it != row.onHost.end() && it->second.size() > 1) {
                const long item = problems_->InsertItem(problems_->GetItemCount(), u(host));
                problems_->SetItem(item, 1, wxString::Format("%d", it->second[1].line));
                problems_->SetItem(item, 2, wxString::Format("key listed %zu times", it->second.size()));
                problems_->SetItem(item, 3, u(row.fingerprint + " " + it->second[1].comment));
            }
    }
    problems_->Thaw();

    showDetail();
    updateStatus();
}

void KeysDialog::showDetail() {
    const KeyRow* key = selectedKey();
    detail_->Freeze();
    detail_->DeleteAllItems();
    if (key) {
        // Hosts that have the key first, then those that don't, then the rest.
        std::vector<std::string> order;
        const std::vector<std::string> visible = shownEntries();
        for (const auto& h : visible)
            if (key->onHost.count(h)) order.push_back(h);
        for (const auto& h : visible)
            if (!key->onHost.count(h)) order.push_back(h);
        for (const auto& host : order) {
            const auto& result = results_[host];
            const auto on = key->onHost.find(host);
            const long item = detail_->InsertItem(detail_->GetItemCount(), u(host));
            if (!result) {
                detail_->SetItem(item, 1, wxString::FromUTF8("loading…"));
            } else if (!result->error.empty()) {
                detail_->SetItem(item, 1, "unknown (error)");
            } else if (on == key->onHost.end()) {
                detail_->SetItem(item, 1, result->exists ? "no" : "no (no file)");
                detail_->SetItem(item, 5, u(result->path));
            } else {
                const AuthorizedKey& k = on->second.front();
                detail_->SetItem(item, 1, on->second.size() > 1
                                              ? wxString::Format("yes (%zu times)", on->second.size())
                                              : wxString("yes"));
                detail_->SetItem(item, 2, u(k.comment));
                detail_->SetItem(item, 3, u(k.options));
                detail_->SetItem(item, 4, wxString::Format("%d", k.line));
                detail_->SetItem(item, 5, u(result->path));
            }
        }
    }
    detail_->Thaw();
    FindWindow(wxID_COPY)->Enable(key != nullptr);
    FindWindow(wxID_REMOVE)->Enable(key != nullptr);
    std::size_t readable = 0, on = 0;
    for (const auto& e : shownEntries()) {
        const auto& r = results_.at(e);
        if (!r || !r->error.empty()) continue;
        ++readable;
        if (key && key->onHost.count(e)) ++on;
    }
    spreadButton_->Enable(key != nullptr && on < readable);
}

void KeysDialog::updateStatus() {
    std::size_t loading = 0, failed = 0, invalid = 0;
    std::set<std::string> users;
    for (const auto& [host, result] : results_) {
        if (!result) ++loading;
        else if (!result->error.empty()) ++failed;
        else {
            invalid += result->file.invalid.size();
            users.insert(result->user);
        }
    }
    wxString text = wxString::Format("%zu distinct key%s", rows_.size(), rows_.size() == 1 ? "" : "s");
    if (users.size() == 1) text += " for user " + u(*users.begin());
    else if (users.size() > 1) text += wxString::Format(" for %zu different users", users.size());
    if (loading) text += wxString::Format(wxString::FromUTF8("  ·  reading %zu "), loading) + noun(loading) + wxString::FromUTF8("…");
    if (failed) text += wxString::Format(wxString::FromUTF8("  ·  %zu "), failed) + noun(failed) + " could not be read";
    if (invalid) text += wxString::Format(wxString::FromUTF8("  ·  %zu invalid line%s"), invalid, invalid == 1 ? "" : "s");
    status_->SetLabel(text);
}

void KeysDialog::copySelectedKey() {
    const KeyRow* key = selectedKey();
    if (!key || key->onHost.empty()) return;
    const AuthorizedKey& k = key->onHost.begin()->second.front();
    std::string line = k.type + " " + k.blob;
    if (const std::string c = key->commonComment(); !c.empty()) line += " " + c;
    if (wxTheClipboard->Open()) {
        wxTheClipboard->SetData(new wxTextDataObject(u(line)));
        wxTheClipboard->Close();
    }
}

}  // namespace magshell

namespace magshell {

void KeysDialog::removeSelectedKey() {
    const KeyRow* key = selectedKey();
    if (!key) return;

    // Candidates: the entries the filters let through that have the key.
    std::vector<CommentOut> edits;
    wxArrayString labels;
    wxString skipped;
    for (const auto& host : shownEntries()) {
        const auto on = key->onHost.find(host);
        if (on == key->onHost.end()) continue;
        const auto& result = results_[host];
        if (!result || !result->error.empty()) continue;
        if (!result->utf8) {
            skipped += "\n  " + u(host) + ": the file is not valid UTF-8; edit it by hand";
            continue;
        }
        CommentOut edit;
        edit.host = host;
        edit.sha256 = result->sha256;
        wxString lineList;
        for (const auto& k : on->second) {
            edit.lines.emplace_back(k.line, k.blob);
            lineList += (lineList.empty() ? "" : ", ") + wxString::Format("%d", k.line);
        }
        edit.description = key->fingerprint;
        if (const std::string c = key->commonComment(); !c.empty()) edit.description += " (" + c + ")";
        wxString label = u(host) + "  (line" + (on->second.size() > 1 ? "s " : " ") + lineList + ")";
        if (result->file.keys.size() == on->second.size())
            label += wxString::FromUTF8("  — its only key: nobody can log in with a key afterwards");
        labels.Add(label);
        edits.push_back(std::move(edit));
    }
    if (edits.empty()) {
        wxMessageBox("There is nothing to remove." + skipped, "Remove Key", wxOK | wxICON_INFORMATION, this);
        return;
    }

    wxString message = "Comment out this key in authorized_keys on the checked " + noun(2) + "?\n\n" +
                       keyKind(key->type, key->bits) + "  " + u(key->fingerprint) + "\n" +
                       u(key->commonComment()) +
                       wxString::FromUTF8("\n\nThe lines stay in the file, prefixed with "
                                          "\u201c# disabled by magshell <date>:\u201d. If magshell "
                                          "itself logs in with this key, new connections will fail.");
    if (!skipped.empty()) message += "\n\nSkipped:" + skipped;
    wxMultiChoiceDialog dlg(this, message, "Remove Key", labels);
    wxArrayInt all;
    for (std::size_t i = 0; i < labels.size(); ++i) all.Add(static_cast<int>(i));
    dlg.SetSelections(all);
    if (dlg.ShowModal() != wxID_OK) return;

    std::vector<CommentOut> chosen;
    for (const int i : dlg.GetSelections()) chosen.push_back(edits[static_cast<std::size_t>(i)]);
    if (chosen.empty() || !onCommentOut) return;
    for (const auto& e : chosen) setLoading(e.host);
    onCommentOut(chosen);
}

}  // namespace magshell

namespace magshell {

namespace {

// Line for authorized_keys, normalised: single spaces between the fields.
std::string keyLine(const AuthorizedKey& k) {
    std::string line;
    if (!k.options.empty()) line = k.options + " ";
    line += k.type + " " + k.blob;
    if (!k.comment.empty()) line += " " + k.comment;
    return line;
}

// The public keys in the local ~/.ssh/*.pub files, with their file names.
std::vector<std::pair<std::string, AuthorizedKey>> localPublicKeys() {
    // Read by the magshell-keys helper, so magshell needn't have access to
    // ~/.ssh; if it can't, there are just no suggestions.
    std::vector<std::pair<std::string, AuthorizedKey>> out;
    const auto scan = runKeysHelper({}, nullptr);
    if (!scan) return out;
    for (const auto& f : scan->publicFiles)
        for (const auto& key : f.keys) out.emplace_back(f.name, key);
    return out;
}

// Asks for public keys and the hosts to add them to.
class AddKeyDialog : public wxDialog {
public:
    struct Host {
        std::string name;
        std::string error;  // can't be changed: unreadable, not UTF-8, ...
        std::set<std::string> active;  // identities of the keys it has
    };

    // A ready-made key offered in the drop-down.
    struct Suggestion {
        wxString label;
        std::string line;
    };

    AddKeyDialog(wxWindow* parent, const wxString& text, std::vector<Host> hosts,
                 std::vector<Suggestion> suggestions)
        : wxDialog(parent, wxID_ANY, "Add Key", wxDefaultPosition, wxSize(900, 620),
                   wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
          hosts_(std::move(hosts)), suggestions_(std::move(suggestions)) {
        auto* sizer = new wxBoxSizer(wxVERTICAL);

        auto* pickRow = new wxBoxSizer(wxHORIZONTAL);
        pickRow->Add(new wxStaticText(this, wxID_ANY, "Choose a key:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
        pick_ = new wxChoice(this, wxID_ANY);
        pick_->Append(suggestions_.empty()
                          ? wxString::FromUTF8("(no local keys in ~/.ssh, and no key only some hosts have)")
                          : wxString::FromUTF8("— a local key from ~/.ssh, or one only some hosts have —"));
        for (const auto& sg : suggestions_) pick_->Append(sg.label);
        pick_->SetSelection(0);
        pick_->Enable(!suggestions_.empty());
        pickRow->Add(pick_, 1, wxALIGN_CENTER_VERTICAL);
        sizer->Add(pickRow, 0, wxEXPAND | wxLEFT | wxRIGHT | wxTOP, 8);
        pick_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { useSuggestion(); });
        sizer->Add(new wxStaticText(this, wxID_ANY,
                                    "Public key(s), one per line as in a .pub file or authorized_keys "
                                    "(options and comment allowed):"),
                   0, wxALL, 8);
        text_ = new wxTextCtrl(this, wxID_ANY, text, wxDefaultPosition, FromDIP(wxSize(-1, 110)),
                               wxTE_MULTILINE | wxTE_DONTWRAP);
        text_->SetFont(wxFont(wxFontInfo(9).Family(wxFONTFAMILY_TELETYPE)));
        sizer->Add(text_, 0, wxEXPAND | wxLEFT | wxRIGHT, 8);
        auto* row = new wxBoxSizer(wxHORIZONTAL);
        auto* load = new wxButton(this, wxID_ANY, "&Load from File...");
        row->Add(load, 0, wxALIGN_CENTER_VERTICAL);
        parsed_ = new wxStaticText(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxST_NO_AUTORESIZE);
        row->Add(parsed_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 12);
        sizer->Add(row, 0, wxEXPAND | wxALL, 8);

        sizer->Add(new wxStaticText(this, wxID_ANY, "Add to:"), 0, wxLEFT | wxRIGHT, 8);
        list_ = new wxCheckListBox(this, wxID_ANY);
        sizer->Add(list_, 1, wxEXPAND | wxALL, 8);

        auto* buttons = new wxStdDialogButtonSizer;
        ok_ = new wxButton(this, wxID_OK, "&Add");
        buttons->AddButton(ok_);
        buttons->AddButton(new wxButton(this, wxID_CANCEL));
        buttons->Realize();
        sizer->Add(buttons, 0, wxEXPAND | wxALL, 8);
        SetSizer(sizer);

        text_->Bind(wxEVT_TEXT, [this](wxCommandEvent&) { update(); });
        list_->Bind(wxEVT_CHECKLISTBOX, [this](wxCommandEvent& e) {
            // Hosts with nothing to add can't be ticked.
            const auto i = static_cast<unsigned>(e.GetInt());
            if (list_->IsChecked(i) && adds_[i] == 0) list_->Check(i, false);
            updateOk();
        });
        load->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { loadFile(); });
        update();
        text_->SetFocus();
    }

    const std::vector<AuthorizedKey>& keys() const { return keys_; }

    // Adds the chosen suggestion's line to the text, unless that key is already there.
    void useSuggestion() {
        const int i = pick_->GetSelection();
        pick_->SetSelection(0);
        if (i <= 0) return;
        const std::string& line = suggestions_[static_cast<std::size_t>(i - 1)].line;
        const auto key = parseAuthorizedKeyLine(line);
        if (!key) return;
        for (const auto& k : parseAuthorizedKeys(text_->GetValue().utf8_string()).keys)
            if (k.identity() == key->identity()) return;
        wxString current = text_->GetValue();
        if (!current.empty() && !current.EndsWith("\n")) current += "\n";
        text_->SetValue(current + u(line) + "\n");
        text_->SetInsertionPointEnd();
    }
    std::vector<std::string> chosenHosts() const {
        std::vector<std::string> out;
        for (unsigned i = 0; i < list_->GetCount(); ++i)
            if (list_->IsChecked(i)) out.push_back(hosts_[i].name);
        return out;
    }

private:
    void loadFile() {
        wxFileDialog dlg(this, "Load public key", wxGetHomeDir() + "/.ssh", "",
                         "Public keys (*.pub)|*.pub|All files (*)|*", wxFD_OPEN | wxFD_FILE_MUST_EXIST);
        if (dlg.ShowModal() != wxID_OK) return;
        // Read by the helper, which passes on public keys only.
        std::string error;
        const auto scan = runKeysHelper({"--public-file", dlg.GetPath().utf8_string()}, &error);
        if (!scan || scan->publicFiles.empty()) {
            wxMessageBox(u(error), "Load Public Key", wxOK | wxICON_WARNING, this);
            return;
        }
        wxString content;
        for (const auto& k : scan->publicFiles.front().keys)
            content += u(k.type + " " + k.blob + (k.comment.empty() ? "" : " " + k.comment)) + "\n";
        wxString current = text_->GetValue();
        if (!current.empty() && !current.EndsWith("\n")) current += "\n";
        text_->SetValue(current + content);
    }

    void update() {
        keys_.clear();
        wxString problem;
        const std::string text = text_->GetValue().utf8_string();
        if (text.find("PRIVATE KEY") != std::string::npos) {
            problem = "This is a private key. Paste the public key (.pub) instead.";
        } else {
            std::set<std::string> seen;
            const auto file = parseAuthorizedKeys(text);
            for (const auto& k : file.keys)
                if (seen.insert(k.identity()).second) keys_.push_back(k);
            if (!file.invalid.empty())
                problem = wxString::Format("Line %d: ", file.invalid[0].line) + u(file.invalid[0].error);
        }
        if (!problem.empty()) keys_.clear();

        if (!problem.empty()) {
            parsed_->SetForegroundColour(*wxRED);
            parsed_->SetLabel(problem);
        } else {
            parsed_->SetForegroundColour(GetForegroundColour());
            if (keys_.empty()) {
                parsed_->SetLabel("No key yet.");
            } else if (keys_.size() == 1) {
                const auto& k = keys_[0];
                parsed_->SetLabel(keyKind(k.type, sshKeyBits(k.type, k.material)) + "  " +
                                  u(sshFingerprint(k.material)) + "  " + u(k.comment));
            } else {
                parsed_->SetLabel(wxString::Format("%zu keys.", keys_.size()));
            }
        }

        list_->Clear();
        adds_.clear();
        for (const auto& h : hosts_) {
            std::size_t n = 0;
            if (h.error.empty())
                for (const auto& k : keys_) n += !h.active.count(k.identity());
            const wxString dash = wxString::FromUTF8("  —  ");
            wxString label = u(h.name);
            if (!h.error.empty()) label += dash + u(h.error);
            else if (keys_.empty()) {}
            else if (n == 0) label += dash + (keys_.size() == 1 ? "already has it" : "already has them all");
            else if (n == keys_.size()) label += dash + (keys_.size() == 1 ? wxString("will get it")
                                                                          : wxString::Format("will get all %zu", n));
            else label += dash + wxString::Format("will get %zu, already has %zu", n, keys_.size() - n);
            const unsigned i = list_->Append(label);
            list_->Check(i, n > 0);
            adds_.push_back(n);
        }
        updateOk();
    }

    void updateOk() {
        bool any = false;
        for (unsigned i = 0; i < list_->GetCount(); ++i) any |= list_->IsChecked(i);
        ok_->Enable(any && !keys_.empty());
    }

    std::vector<Host> hosts_;
    std::vector<Suggestion> suggestions_;
    wxChoice* pick_ = nullptr;
    std::vector<AuthorizedKey> keys_;
    std::vector<std::size_t> adds_;  // keys each host would get
    wxTextCtrl* text_ = nullptr;
    wxStaticText* parsed_ = nullptr;
    wxCheckListBox* list_ = nullptr;
    wxButton* ok_ = nullptr;
};

}  // namespace

void KeysDialog::addKeys(const wxString& text) {
    // Offered: the entries the Host and Account filters let through.
    const std::vector<std::string> visible = shownEntries();
    std::vector<AddKeyDialog::Host> hosts;
    for (const auto& name : visible) {
        AddKeyDialog::Host h;
        h.name = name;
        const auto& result = results_[name];
        if (!result) h.error = "still reading";
        else if (!result->error.empty()) h.error = "cannot read: " + result->error;
        else if (!result->utf8) h.error = "file is not valid UTF-8; edit it by hand";
        else
            for (const auto& k : result->file.keys) h.active.insert(k.identity());
        hosts.push_back(std::move(h));
    }

    // How many of the readable hosts have each key, for the drop-down labels.
    std::size_t readable = 0;
    for (const auto& name : visible)
        if (const auto& r = results_.at(name); r && r->error.empty()) ++readable;
    auto coverage = [&](const std::string& identity) {
        std::size_t n = 0;
        for (const auto& row : rows_)
            if (row.identity == identity)
                for (const auto& name : visible) n += row.onHost.count(name);
        return n;
    };
    auto onHosts = [&](std::size_t n) {
        if (n == 0) return "on none of the " + noun(2);
        if (n == readable) return readable == 1 ? "already on the " + noun(1) : "already on all " + noun(2);
        return wxString::Format("on %zu of %zu ", n, readable) + noun(readable);
    };

    std::vector<AddKeyDialog::Suggestion> suggestions;
    std::set<std::string> offered;
    for (const auto& [file, key] : localPublicKeys()) {
        if (!offered.insert(key.identity()).second) continue;
        suggestions.push_back({u(file) + wxString::FromUTF8("  ·  ") + keyKind(key.type, sshKeyBits(key.type, key.material)) +
                                   "  " + u(key.comment) + wxString::FromUTF8("  ·  ") + onHosts(coverage(key.identity())),
                               keyLine(key)});
    }
    for (const auto& row : rows_) {  // most widespread first
        const std::size_t n = coverage(row.identity);
        if (n == 0 || n >= readable || !offered.insert(row.identity).second) continue;
        const AuthorizedKey& k = row.onHost.begin()->second.front();
        std::string line = k.type + " " + k.blob;  // options are host-specific: left out
        if (const std::string c = row.commonComment(); !c.empty()) line += " " + c;
        suggestions.push_back({onHosts(n) + wxString::FromUTF8("  ·  ") +
                                   keyKind(row.type, row.bits) + "  " + u(row.commonComment()) + "  " +
                                   u(row.fingerprint.substr(0, 19)) + wxString::FromUTF8("…"),
                               line});
    }

    AddKeyDialog dlg(this, text, std::move(hosts), std::move(suggestions));
    if (dlg.ShowModal() != wxID_OK || !onAppend) return;

    std::vector<Append> edits;
    for (const auto& host : dlg.chosenHosts()) {
        const auto& result = results_[host];
        if (!result || !result->error.empty()) continue;
        std::set<std::string> active;
        for (const auto& k : result->file.keys) active.insert(k.identity());
        Append edit;
        edit.host = host;
        edit.sha256 = result->sha256;
        for (const auto& k : dlg.keys()) {
            if (active.count(k.identity())) continue;
            edit.keys.emplace_back(keyLine(k), k.blob);
            if (!edit.description.empty()) edit.description += ", ";
            edit.description += sshFingerprint(k.material);
            if (!k.comment.empty()) edit.description += " (" + k.comment + ")";
        }
        if (!edit.keys.empty()) edits.push_back(std::move(edit));
    }
    if (edits.empty()) return;
    for (const auto& e : edits) setLoading(e.host);
    onAppend(edits);
}

}  // namespace magshell
