#include "KeysDialog.h"

#include <algorithm>
#include <set>

#include <wx/button.h>
#include <wx/choicdlg.h>
#include <wx/choice.h>
#include <wx/clipbrd.h>
#include <wx/listctrl.h>
#include <wx/msgdlg.h>
#include <wx/notebook.h>
#include <wx/sizer.h>
#include <wx/splitter.h>
#include <wx/stattext.h>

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
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    top->Add(new wxStaticText(this, wxID_ANY, "Show keys on:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
    filter_ = new wxChoice(this, wxID_ANY);
    filter_->Append(wxString::Format("all %zu hosts", hosts_.size()));
    for (const auto& h : hosts_) filter_->Append(u(h));
    filter_->SetSelection(0);
    top->Add(filter_, 0, wxALIGN_CENTER_VERTICAL);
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
    auto* remove = new wxButton(this, wxID_REMOVE, "Re&move Key...");
    remove->SetToolTip("Comment out this key's lines in authorized_keys on the hosts you choose");
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    buttons->Add(copy, 0, wxRIGHT, 6);
    buttons->Add(remove);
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

    filter_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { rebuild(); });
    keys_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent&) { showDetail(); });
    keys_->Bind(wxEVT_LIST_ITEM_DESELECTED, [this](wxListEvent&) { showDetail(); });
    copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { copySelectedKey(); });
    remove->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { removeSelectedKey(); });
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
    if (const auto it = results_.find(host); it != results_.end()) it->second.reset();
    rebuild();
}

void KeysDialog::setResult(const std::string& host, HostResult result) {
    const auto it = results_.find(host);
    if (it == results_.end()) return;
    it->second = std::move(result);
    rebuild();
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

    std::size_t readable = 0;
    for (const auto& [host, result] : results_)
        if (result && result->error.empty()) ++readable;

    const int f = filter_->GetSelection();
    const std::string onlyHost = f > 0 ? hosts_[static_cast<std::size_t>(f - 1)] : std::string();

    keys_->Freeze();
    keys_->DeleteAllItems();
    shown_.clear();
    long reselect = -1;
    for (std::size_t i = 0; i < rows_.size(); ++i) {
        const KeyRow& row = rows_[i];
        if (!onlyHost.empty() && !row.onHost.count(onlyHost)) continue;
        const long item = keys_->InsertItem(keys_->GetItemCount(), keyKind(row.type, row.bits));
        keys_->SetItem(item, 1, u(row.fingerprint));
        wxString comment = u(row.commonComment());
        if (const std::size_t n = row.commentCount(); n > 1)
            comment += wxString::Format("  (+%zu other comment%s)", n - 1, n > 2 ? "s" : "");
        keys_->SetItem(item, 2, comment);
        keys_->SetItem(item, 3, wxString::Format("%zu of %zu", row.onHost.size(), readable));
        shown_.push_back(i);
        if (row.identity == selected) reselect = item;
    }
    if (reselect >= 0) keys_->Select(reselect);
    keys_->Thaw();

    problems_->Freeze();
    problems_->DeleteAllItems();
    for (const auto& host : hosts_) {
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
        for (const auto& h : hosts_)
            if (key->onHost.count(h)) order.push_back(h);
        for (const auto& h : hosts_)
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
    if (loading) text += wxString::Format(wxString::FromUTF8("  ·  reading %zu host%s…"), loading, loading == 1 ? "" : "s");
    if (failed) text += wxString::Format(wxString::FromUTF8("  ·  %zu host%s could not be read"), failed, failed == 1 ? "" : "s");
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

    // Candidates: hosts that have the key (just the filtered host, if any).
    const int f = filter_->GetSelection();
    const std::string onlyHost = f > 0 ? hosts_[static_cast<std::size_t>(f - 1)] : std::string();
    std::vector<CommentOut> edits;
    wxArrayString labels;
    wxString skipped;
    for (const auto& host : hosts_) {
        const auto on = key->onHost.find(host);
        if (on == key->onHost.end() || (!onlyHost.empty() && host != onlyHost)) continue;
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

    wxString message = "Comment out this key in authorized_keys on the checked hosts?\n\n" +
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
