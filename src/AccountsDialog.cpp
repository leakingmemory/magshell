// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "AccountsDialog.h"

#include <ctime>
#include <sstream>

#include <wx/button.h>
#include <wx/checkbox.h>
#include <wx/choice.h>
#include <wx/clipbrd.h>
#include <wx/listctrl.h>
#include <wx/sizer.h>
#include <wx/settings.h>
#include <wx/stattext.h>

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

enum Column { ColHost, ColAccount, ColUid, ColShell, ColPassword, ColChanged, ColSsh, ColNotes };
enum Show { ShowAll, ShowCanLogIn, ShowPassword, ShowProblems };

wxColour severityColour(AccountSeverity s) {
    switch (s) {
    case AccountSeverity::Fail: return wxColour(205, 40, 40);
    case AccountSeverity::Warn: return wxColour(200, 120, 0);
    default: return wxNullColour;
    }
}

std::string date(const std::optional<long long>& t) {
    if (!t) return "";
    const std::time_t tt = static_cast<std::time_t>(*t);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &tt);
#else
    gmtime_r(&tt, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d", &tm);
    return buf;
}

std::string passwordText(const LoginAccount& a) {
    if (a.password == "set") return "set" + (a.scheme.empty() ? "" : " (" + a.scheme + ")");
    if (a.password == "locked") return "locked" + (a.scheme.empty() ? "" : " (" + a.scheme + ")");
    if (a.password == "disabled") return "none";
    return a.password;
}

std::string shellText(const LoginAccount& a) {
    const auto slash = a.shell.rfind('/');
    std::string s = slash == std::string::npos ? a.shell : a.shell.substr(slash + 1);
    if (!a.shellOk && !s.empty() && s != "nologin" && s != "false") s += " (not a login shell)";
    return s;
}

std::string notesText(const AccountAssessment& r) {
    std::string out;
    for (const auto& n : r.notes) {
        if (!out.empty()) out += "; ";
        out += (n.severity == AccountSeverity::Fail ? "✗ " : n.severity == AccountSeverity::Warn ? "! " : "") + n.text;
    }
    return out;
}

// sshd's settings in a sentence, for the detail line.
std::string sshdSummary(const HostAccounts& h) {
    auto get = [&](const char* k, const char* fallback) {
        const auto it = h.sshd.find(k);
        return it == h.sshd.end() || it->second.empty() ? std::string(fallback) : it->second.back();
    };
    std::string s = "sshd (" + (h.sshdSource.empty() ? std::string("?") : h.sshdSource) + "): PasswordAuthentication " +
                    get("passwordauthentication", "yes") + ", KbdInteractiveAuthentication " +
                    get("kbdinteractiveauthentication", "yes") + ", UsePAM " + get("usepam", "no") +
                    ", PubkeyAuthentication " + get("pubkeyauthentication", "yes") + ", PermitRootLogin " +
                    get("permitrootlogin", "prohibit-password") + ", PermitEmptyPasswords " +
                    get("permitemptypasswords", "no");
    for (const char* k : {"allowusers", "allowgroups", "denyusers", "denygroups", "authenticationmethods"}) {
        const auto it = h.sshd.find(k);
        if (it == h.sshd.end()) continue;
        std::string v;
        for (const auto& line : it->second) v += (v.empty() ? "" : " ") + line;
        s += std::string(", ") + k + " " + v;
    }
    return s + ". Match blocks aren't taken into account.";
}

}  // namespace

AccountsDialog::AccountsDialog(wxWindow* parent, const wxString& what, std::vector<std::string> hosts)
    : wxDialog(parent, wxID_ANY, "Login Accounts: " + what, wxDefaultPosition, wxSize(1200, 640),
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER | wxMAXIMIZE_BOX),
      hosts_(std::move(hosts)) {
    for (const auto& h : hosts_) results_[h] = std::nullopt;

    auto* top = new wxBoxSizer(wxHORIZONTAL);
    top->Add(new wxStaticText(this, wxID_ANY, "&Host:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
    hostFilter_ = new wxChoice(this, wxID_ANY);
    top->Add(hostFilter_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    top->Add(new wxStaticText(this, wxID_ANY, "&Show:"), 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 6);
    showFilter_ = new wxChoice(this, wxID_ANY);
    showFilter_->Append("all accounts");
    showFilter_->Append("accounts that can log in");
    showFilter_->Append("accounts with a password");
    showFilter_->Append("accounts with problems");
    showFilter_->SetSelection(ShowCanLogIn);
    top->Add(showFilter_, 0, wxALIGN_CENTER_VERTICAL | wxRIGHT, 12);
    system_ = new wxCheckBox(this, wxID_ANY, "S&ystem accounts");
    system_->SetToolTip("Include service accounts (uid below 1000, other than root)");
    top->Add(system_, 0, wxALIGN_CENTER_VERTICAL);
    status_ = new wxStaticText(this, wxID_ANY, "");
    top->Add(status_, 1, wxALIGN_CENTER_VERTICAL | wxLEFT, 16);
    refillHosts();

    list_ = new wxListView(this, wxID_ANY, wxDefaultPosition, wxDefaultSize, wxLC_REPORT | wxLC_SINGLE_SEL);
    list_->AppendColumn("Host", wxLIST_FORMAT_LEFT, FromDIP(130));
    list_->AppendColumn("Account", wxLIST_FORMAT_LEFT, FromDIP(110));
    list_->AppendColumn("UID", wxLIST_FORMAT_RIGHT, FromDIP(60));
    list_->AppendColumn("Shell", wxLIST_FORMAT_LEFT, FromDIP(90));
    list_->AppendColumn("Password", wxLIST_FORMAT_LEFT, FromDIP(130));
    list_->AppendColumn("Changed", wxLIST_FORMAT_LEFT, FromDIP(90));
    list_->AppendColumn("SSH login", wxLIST_FORMAT_LEFT, FromDIP(130));
    list_->AppendColumn("Notes", wxLIST_FORMAT_LEFT, FromDIP(420));

    detail_ = new wxStaticText(this, wxID_ANY, "", wxDefaultPosition, wxDefaultSize, wxST_NO_AUTORESIZE);
    detail_->SetMinSize(FromDIP(wxSize(-1, 96)));

    auto* buttons = new wxBoxSizer(wxHORIZONTAL);
    auto* refresh = new wxButton(this, wxID_REFRESH, "&Refresh");
    auto* copy = new wxButton(this, wxID_COPY, "&Copy Report");
    copy->SetToolTip("Copy the accounts shown as text");
    buttons->Add(refresh, 0, wxRIGHT, 6);
    buttons->Add(copy);
    buttons->AddStretchSpacer();
    buttons->Add(new wxButton(this, wxID_CLOSE, "Close"));

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(top, 0, wxEXPAND | wxALL, 12);
    sizer->Add(list_, 1, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(detail_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(buttons, 0, wxEXPAND | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizer(sizer);
    SetEscapeId(wxID_CLOSE);
    CentreOnParent();

    hostFilter_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { rebuild(); });
    showFilter_->Bind(wxEVT_CHOICE, [this](wxCommandEvent&) { rebuild(); });
    system_->Bind(wxEVT_CHECKBOX, [this](wxCommandEvent&) { rebuild(); });
    list_->Bind(wxEVT_LIST_ITEM_SELECTED, [this](wxListEvent&) { showDetail(); });
    list_->Bind(wxEVT_LIST_ITEM_DESELECTED, [this](wxListEvent&) { showDetail(); });
    refresh->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        setLoading();
        if (onRefresh) onRefresh();
    });
    copy->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        if (wxTheClipboard->Open()) {
            wxTheClipboard->SetData(new wxTextDataObject(u(report())));
            wxTheClipboard->Close();
        }
    });
    Bind(wxEVT_BUTTON, [this](wxCommandEvent&) { Destroy(); }, wxID_CLOSE);
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent&) { Destroy(); });
    rebuild();
}

void AccountsDialog::setLoading() {
    for (auto& [h, r] : results_) r.reset();
    rebuild();
}

void AccountsDialog::setResult(const std::string& host, HostResult result) {
    results_[host] = std::move(result);
    rebuild();
}

void AccountsDialog::refillHosts() {
    const wxString keep = hostFilter_->GetSelection() > 0 ? hostFilter_->GetStringSelection() : wxString();
    hostFilter_->Clear();
    hostFilter_->Append(wxString::Format("all %zu host%s", hosts_.size(), hosts_.size() == 1 ? "" : "s"));
    int select = 0;
    for (const auto& h : hosts_) {
        const int i = hostFilter_->Append(u(h));
        if (u(h) == keep) select = i;
    }
    hostFilter_->SetSelection(select);
}

std::vector<AccountsDialog::Row> AccountsDialog::rows() const {
    std::vector<Row> out;
    const int hostSel = hostFilter_->GetSelection();
    const int show = showFilter_->GetSelection();
    const bool system = system_->GetValue();
    for (std::size_t i = 0; i < hosts_.size(); ++i) {
        const std::string& host = hosts_[i];
        if (hostSel > 0 && static_cast<std::size_t>(hostSel - 1) != i) continue;
        const auto& r = results_.at(host);
        if (!r) {
            out.push_back({host, nullptr, {}, "reading..."});
            continue;
        }
        if (!r->error.empty()) {
            out.push_back({host, nullptr, {}, r->error, r->skipped});
            continue;
        }
        for (const auto& a : r->accounts.accounts) {
            AccountAssessment as = assessAccount(r->accounts, a);
            // Problems always show, system account or not.
            const bool problem = as.worst >= AccountSeverity::Warn;
            if (as.systemAccount && !system && !problem) continue;
            if (show == ShowCanLogIn && !as.canLogIn && !problem) continue;
            if (show == ShowPassword && a.password != "set" && a.password != "empty") continue;
            if (show == ShowProblems && !problem) continue;
            out.push_back({host, &a, std::move(as), {}});
        }
    }
    return out;
}

void AccountsDialog::rebuild() {
    shown_ = rows();
    list_->Freeze();
    list_->DeleteAllItems();
    std::size_t accounts = 0, problems = 0, reading = 0, failed = 0, skipped = 0;
    for (std::size_t i = 0; i < shown_.size(); ++i) {
        const Row& row = shown_[i];
        const long item = list_->InsertItem(static_cast<long>(i), u(row.host));
        if (!row.account) {
            list_->SetItem(item, ColNotes, u(row.note));
            if (row.note == "reading..." || row.skipped) {
                ++(row.skipped ? skipped : reading);
                list_->SetItemTextColour(item, wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
            } else {
                ++failed;
                list_->SetItemTextColour(item, severityColour(AccountSeverity::Fail));
            }
            continue;
        }
        const LoginAccount& a = *row.account;
        ++accounts;
        problems += row.assessment.worst >= AccountSeverity::Warn;
        list_->SetItem(item, ColAccount, u(a.user));
        list_->SetItem(item, ColUid, wxString::Format("%lld", a.uid));
        list_->SetItem(item, ColShell, u(shellText(a)));
        list_->SetItem(item, ColPassword, u(passwordText(a)));
        list_->SetItem(item, ColChanged, u(date(a.changed)));
        list_->SetItem(item, ColSsh, u(row.assessment.sshLogin));
        list_->SetItem(item, ColNotes, u(notesText(row.assessment)));
        if (const wxColour c = severityColour(row.assessment.worst); c.IsOk()) list_->SetItemTextColour(item, c);
        else if (!row.assessment.canLogIn)
            list_->SetItemTextColour(item, wxSystemSettings::GetColour(wxSYS_COLOUR_GRAYTEXT));
    }
    list_->Thaw();

    wxString status = wxString::Format("%zu account%s shown", accounts, accounts == 1 ? "" : "s");
    if (problems) status += wxString::Format(", %zu with problems", problems);
    if (reading) status += wxString::Format(", %zu host%s reading", reading, reading == 1 ? "" : "s");
    if (failed) status += wxString::Format(", %zu host%s failed", failed, failed == 1 ? "" : "s");
    if (skipped) status += wxString::Format(", %zu host%s not superuser", skipped, skipped == 1 ? "" : "s");
    status_->SetLabel(status);
    status_->SetForegroundColour(problems ? severityColour(AccountSeverity::Fail) : wxNullColour);
    showDetail();
}

void AccountsDialog::showDetail() {
    const long sel = list_->GetFirstSelected();
    std::string text;
    if (sel >= 0 && static_cast<std::size_t>(sel) < shown_.size()) {
        const Row& row = shown_[static_cast<std::size_t>(sel)];
        if (row.account) {
            const LoginAccount& a = *row.account;
            text = a.user + "@" + row.host;
            if (!a.gecos.empty()) text += " (" + a.gecos + ")";
            text += ": home " + a.home + ", shell " + a.shell;
            if (!a.groups.empty()) {
                text += ", groups";
                for (const auto& g : a.groups) text += " " + g;
            }
            text += ", " + std::to_string(a.keys) + " authorized key" + (a.keys == 1 ? "" : "s");
            if (a.passwordExpires) text += ", password expires " + date(a.passwordExpires);
            if (a.expires) text += ", account expires " + date(a.expires);
            text += ".";
            for (const auto& n : row.assessment.notes) text += "\n  \u2022 " + n.text;
            text += "\n";
        } else {
            text = row.host + ": " + row.note + "\n";
        }
        if (const auto& r = results_.at(row.host); r && r->error.empty()) text += sshdSummary(r->accounts);
    } else {
        text = "Accounts that can't log in are greyed; problems are red, warnings orange. "
               "The password hashes never leave the hosts, only whether a password is set and its scheme.";
    }
    detail_->SetLabel(u(text));
    detail_->Wrap(list_->GetSize().x > 0 ? list_->GetSize().x : FromDIP(1100));
}

std::string AccountsDialog::report() const {
    std::ostringstream out;
    std::string lastHost;
    for (const Row& row : shown_) {
        if (row.host != lastHost) {
            out << (lastHost.empty() ? "" : "\n") << row.host << "\n";
            if (const auto& r = results_.at(row.host); r && r->error.empty())
                out << "  " << sshdSummary(r->accounts) << "\n";
            lastHost = row.host;
        }
        if (!row.account) {
            out << "  " << row.note << "\n";
            continue;
        }
        const LoginAccount& a = *row.account;
        out << "  " << a.user << " (uid " << a.uid << ", " << shellText(a) << "): password " << passwordText(a);
        if (a.changed) out << ", changed " << date(a.changed);
        out << ", ssh login " << row.assessment.sshLogin;
        if (const std::string n = notesText(row.assessment); !n.empty()) out << " -- " << n;
        out << "\n";
    }
    return out.str();
}

}  // namespace magshell
