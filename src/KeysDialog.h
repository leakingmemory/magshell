// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <wx/dialog.h>

#include "AuthorizedKeys.h"

class wxChoice;
class wxListEvent;
class wxListView;
class wxStaticText;

namespace magshell {

// Lists the keys in authorized_keys across a set of hosts. Keys are matched
// by type and key material only, so the same key with different comments or
// options on different hosts is one row.
class KeysDialog : public wxDialog {
public:
    KeysDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts);

    struct HostResult {
        std::string error;  // empty on success
        std::string user;
        std::string path;
        bool exists = false;
        std::string sha256;  // of the file as read; edits are refused if it changed
        bool utf8 = true;    // false: shown with replacement characters, not editable
        AuthorizedKeysFile file;
    };
    // Marks every host (or one) as loading again, before re-reading.
    void setLoading();
    void setLoading(const std::string& host);
    void setResult(const std::string& host, HostResult result);

    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;  // re-read the files; results come via setResult

    // Comment out a key's lines in one host's file.
    struct CommentOut {
        std::string host;
        std::string sha256;  // the file as the dialog saw it
        std::vector<std::pair<int, std::string>> lines;  // line number, key material on it
        std::string description;  // for the log: fingerprint and comment
    };
    std::function<void(const std::vector<CommentOut>& edits)> onCommentOut;

    // Append keys to one host's file.
    struct Append {
        std::string host;
        std::string sha256;  // the file as the dialog saw it (empty file if missing)
        std::vector<std::pair<std::string, std::string>> keys;  // full line, base64 material
        std::string description;  // for the log
    };
    std::function<void(const std::vector<Append>& edits)> onAppend;

    // Opens the add-key dialog once every host has been read.
    void addKeyWhenLoaded() { addWhenLoaded_ = true; }

private:
    struct KeyRow {
        std::string identity;
        std::string type;
        std::string material;
        std::string fingerprint;
        int bits = 0;
        std::map<std::string, std::vector<AuthorizedKey>> onHost;  // may repeat in a file
        std::string commonComment() const;
        std::size_t commentCount() const;
    };

    void rebuild();
    void showDetail();
    void updateStatus();
    const KeyRow* selectedKey() const;
    void copySelectedKey();
    void removeSelectedKey();
    // Asks for keys (prefilled with `text`) and the hosts to add them to.
    void addKeys(const wxString& text);
    bool loading() const;

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: loading
    std::vector<KeyRow> rows_;     // all keys, sorted
    std::vector<std::size_t> shown_;  // indices into rows_ shown in keys_

    wxChoice* filter_ = nullptr;   // all hosts, or keys on one host
    wxListView* keys_ = nullptr;
    wxListView* detail_ = nullptr;
    wxListView* problems_ = nullptr;
    wxStaticText* status_ = nullptr;
    wxWindow* spreadButton_ = nullptr;
    bool addWhenLoaded_ = false;
};

}  // namespace magshell
