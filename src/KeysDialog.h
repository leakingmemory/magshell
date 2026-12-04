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
        AuthorizedKeysFile file;
    };
    // Marks every host as loading again (before a refresh).
    void setLoading();
    void setResult(const std::string& host, HostResult result);

    const std::vector<std::string>& hosts() const { return hosts_; }

    std::function<void()> onRefresh;  // re-read the files; results come via setResult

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

    std::vector<std::string> hosts_;
    std::map<std::string, std::optional<HostResult>> results_;  // nullopt: loading
    std::vector<KeyRow> rows_;     // all keys, sorted
    std::vector<std::size_t> shown_;  // indices into rows_ shown in keys_

    wxChoice* filter_ = nullptr;   // all hosts, or keys on one host
    wxListView* keys_ = nullptr;
    wxListView* detail_ = nullptr;
    wxListView* problems_ = nullptr;
    wxStaticText* status_ = nullptr;
};

}  // namespace magshell
