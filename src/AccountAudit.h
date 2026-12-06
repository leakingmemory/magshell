// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace magshell {

// One account's login facts, as the agent's accounts_audit reports them
// (never the password hash itself).
struct LoginAccount {
    std::string user;
    long long uid = -1;
    long long gid = -1;
    std::string gecos, home, shell;
    bool shellOk = false;        // a login shell: in /etc/shells, not nologin/false
    std::string password;        // set, empty, locked, disabled, unknown
    std::string scheme;          // yescrypt, sha512, md5, des, ... (if set)
    std::string lock;            // "!" (Linux passwd -l), "*LOCKED*" (FreeBSD), or ""
    std::optional<long long> changed;          // password last changed (epoch seconds)
    std::optional<long long> passwordExpires;  // when the password must be changed
    std::optional<long long> expires;          // when the account expires
    std::vector<std::string> groups;
    int keys = 0;                // authorized keys
};

struct HostAccounts {
    std::vector<LoginAccount> accounts;
    std::map<std::string, std::vector<std::string>> sshd;  // sshd -T keywords (lower case)
    std::string sshdSource;
    std::string system;  // Linux, FreeBSD, ...
    long long now = 0;
};
HostAccounts parseHostAccounts(const nlohmann::json& result);

enum class AccountSeverity { Ok, Info, Warn, Fail };

struct AccountNote {
    AccountSeverity severity;
    std::string text;
};

// What an account can do, and what is worth knowing about it.
struct AccountAssessment {
    bool systemAccount = false;  // a service account: uid below 1000 other than root
    bool expired = false;
    bool canLogIn = false;       // in some way: console, ssh password or ssh key
    bool sshPassword = false;    // ssh with a password (or keyboard-interactive via PAM)
    bool sshKey = false;         // ssh with an authorized key
    std::string sshLogin;        // "password + key", "key", "password", "no", with qualifiers
    std::vector<AccountNote> notes;
    AccountSeverity worst = AccountSeverity::Ok;
};
AccountAssessment assessAccount(const HostAccounts& host, const LoginAccount& account);

// sshd's AllowUsers/DenyUsers/AllowGroups/DenyGroups for one account (Match
// blocks aside). `conditional` is set when a pattern depends on the client's
// address (user@host), which is then assumed to allow.
bool sshdAllows(const HostAccounts& host, const LoginAccount& account, bool* conditional = nullptr);

// Shell-style wildcard match (* and ?), as sshd's patterns.
bool wildcardMatch(const std::string& pattern, const std::string& text);

}  // namespace magshell
