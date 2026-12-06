// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Login account audit: what each account can do, and what is flagged.
#include <algorithm>
#include <iostream>
#include <string>

#include "AccountAudit.h"

using namespace magshell;
using nlohmann::json;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static const long long kNow = 1796515200;  // 2026-12-06
static const long long kDay = 86400;

static LoginAccount account(const std::string& user, long long uid, const std::string& password,
                            const std::string& scheme = "sha512") {
    LoginAccount a;
    a.user = user;
    a.uid = uid;
    a.shell = "/bin/sh";
    a.shellOk = true;
    a.password = password;
    a.scheme = password == "set" || password == "locked" ? scheme : "";
    a.groups = {user};
    return a;
}

static HostAccounts host(std::map<std::string, std::vector<std::string>> sshd = {}) {
    HostAccounts h;
    h.now = kNow;
    h.sshd = std::move(sshd);
    return h;
}

static bool hasNote(const AccountAssessment& r, AccountSeverity s, const std::string& text) {
    return std::any_of(r.notes.begin(), r.notes.end(), [&](const AccountNote& n) {
        return n.severity == s && n.text.find(text) != std::string::npos;
    });
}

int main() {
    // wildcards
    CHECK(wildcardMatch("*", "alice"));
    CHECK(wildcardMatch("al?ce", "alice"));
    CHECK(wildcardMatch("a*e", "alice"));
    CHECK(!wildcardMatch("a*x", "alice"));
    CHECK(!wildcardMatch("bob", "alice"));
    CHECK(wildcardMatch("*adm*", "sysadmins"));

    // Parsing the agent's reply.
    {
        const json r = {{"now", kNow},
                        {"system", "FreeBSD"},
                        {"sshd_source", "/usr/sbin/sshd -T"},
                        {"sshd", {{"permitrootlogin", {"no"}}}},
                        {"accounts",
                         {{{"user", "alice"},
                           {"uid", 1001},
                           {"shell", "/bin/sh"},
                           {"shell_ok", true},
                           {"password", "set"},
                           {"scheme", "sha512"},
                           {"changed", nullptr},
                           {"expires", kNow - kDay},
                           {"groups", {"wheel"}},
                           {"keys", 2}}}}};
        const HostAccounts h = parseHostAccounts(r);
        CHECK(h.system == "FreeBSD" && h.sshd.at("permitrootlogin") == std::vector<std::string>{"no"});
        CHECK(h.accounts.size() == 1);
        const LoginAccount& a = h.accounts[0];
        CHECK(a.user == "alice" && a.uid == 1001 && a.shellOk && a.keys == 2 && a.groups.size() == 1);
        CHECK(!a.changed && a.expires == kNow - kDay);
        const auto r2 = assessAccount(h, a);
        CHECK(r2.expired && !r2.canLogIn && r2.sshLogin == "no");
        CHECK(hasNote(r2, AccountSeverity::Info, "account expired"));
    }

    // OpenSSH defaults: password and key logins for users, keys only for root.
    {
        const HostAccounts h = host();
        LoginAccount alice = account("alice", 1000, "set");
        alice.keys = 1;
        auto r = assessAccount(h, alice);
        CHECK(r.canLogIn && r.sshPassword && r.sshKey && r.sshLogin == "password + key" && !r.systemAccount);
        CHECK(r.worst == AccountSeverity::Ok);

        LoginAccount root = account("root", 0, "set", "yescrypt");
        root.keys = 1;
        r = assessAccount(h, root);
        CHECK(!r.sshPassword && r.sshKey && r.sshLogin == "key" && !r.systemAccount);
        CHECK(r.worst == AccountSeverity::Ok);
    }

    // Root with password logins allowed.
    {
        const HostAccounts h = host({{"permitrootlogin", {"yes"}}});
        const auto r = assessAccount(h, account("root", 0, "set"));
        CHECK(r.sshPassword && hasNote(r, AccountSeverity::Warn, "root can log in over ssh with a password"));
    }

    // Password authentication off, keyboard-interactive via PAM on (Debian/Ubuntu style).
    {
        HostAccounts h = host({{"passwordauthentication", {"no"}}, {"usepam", {"yes"}},
                               {"kbdinteractiveauthentication", {"yes"}}});
        CHECK(assessAccount(h, account("alice", 1000, "set")).sshPassword);
        h.sshd["kbdinteractiveauthentication"] = {"no"};
        const auto r = assessAccount(h, account("alice", 1000, "set"));
        CHECK(!r.sshPassword && r.canLogIn && r.sshLogin == "no");  // console only
    }

    // Empty passwords: always a problem; over ssh only with PermitEmptyPasswords.
    {
        HostAccounts h = host();
        auto r = assessAccount(h, account("guest", 1002, "empty"));
        CHECK(r.canLogIn && !r.sshPassword && r.worst == AccountSeverity::Fail);
        CHECK(hasNote(r, AccountSeverity::Fail, "empty password: anyone can log in on the console"));
        h.sshd["permitemptypasswords"] = {"yes"};
        r = assessAccount(h, account("guest", 1002, "empty"));
        CHECK(r.sshPassword && hasNote(r, AccountSeverity::Fail, "and over ssh"));
    }

    // Weak and dated hashes; a second uid 0.
    {
        const HostAccounts h = host();
        CHECK(hasNote(assessAccount(h, account("old", 1003, "set", "md5")), AccountSeverity::Fail, "weak password hash (md5)"));
        CHECK(hasNote(assessAccount(h, account("old", 1003, "set", "des")), AccountSeverity::Fail, "weak"));
        CHECK(hasNote(assessAccount(h, account("old", 1003, "set", "sha1")), AccountSeverity::Warn, "dated"));
        CHECK(assessAccount(h, account("new", 1003, "set", "yescrypt")).worst == AccountSeverity::Ok);
        CHECK(assessAccount(h, account("bcrypt", 1003, "set", "bcrypt")).worst == AccountSeverity::Ok);
        // FreeBSD's toor: disabled, it's only worth knowing about.
        auto r = assessAccount(h, account("toor", 0, "disabled"));
        CHECK(!r.systemAccount && !r.canLogIn && r.worst == AccountSeverity::Info);
        CHECK(hasNote(r, AccountSeverity::Info, "uid 0, but disabled"));
        // ... with a password set, or keys it can use, it's a second way in as root.
        r = assessAccount(h, account("toor", 0, "set", "sha512"));
        CHECK(hasNote(r, AccountSeverity::Fail, "second superuser account, and it can be used"));
        LoginAccount keyed = account("toor", 0, "disabled");
        keyed.keys = 1;
        r = assessAccount(h, keyed);
        CHECK(r.sshKey && hasNote(r, AccountSeverity::Fail, "can be used"));
    }

    // Service accounts: keys, but a shell that refuses logins.
    {
        const HostAccounts h = host();
        LoginAccount git = account("git", 999, "locked");
        git.shell = "/usr/sbin/nologin";
        git.shellOk = false;
        git.keys = 3;
        git.lock = "!";
        const auto r = assessAccount(h, git);
        CHECK(r.systemAccount && !r.canLogIn && !r.sshKey && r.sshLogin == "no");
        CHECK(hasNote(r, AccountSeverity::Info, "3 keys, but the shell refuses logins"));
    }

    // Locked accounts: FreeBSD *LOCKED* refuses keys; a Linux "!" lock only without PAM.
    {
        LoginAccount a = account("bob", 1004, "locked");
        a.keys = 1;
        a.lock = "*LOCKED*";
        auto r = assessAccount(host({{"usepam", {"yes"}}}), a);
        CHECK(!r.sshKey && !r.canLogIn && hasNote(r, AccountSeverity::Info, "its keys can't be used"));
        a.lock = "!";
        r = assessAccount(host({{"usepam", {"yes"}}}), a);
        CHECK(r.sshKey && r.canLogIn && !r.sshPassword && r.sshLogin == "key");
        r = assessAccount(host({{"usepam", {"no"}}}), a);
        CHECK(!r.sshKey);
    }

    // AllowUsers / AllowGroups / DenyUsers.
    {
        LoginAccount alice = account("alice", 1000, "set");
        alice.groups = {"alice", "wheel"};
        alice.keys = 1;
        LoginAccount bob = account("bob", 1001, "set");
        bob.keys = 1;
        CHECK(sshdAllows(host({{"allowgroups", {"wheel"}}}), alice));
        CHECK(!sshdAllows(host({{"allowgroups", {"wheel"}}}), bob));
        CHECK(sshdAllows(host({{"allowusers", {"alice bob"}}}), bob));
        CHECK(!sshdAllows(host({{"allowusers", {"ali*"}}}), bob));
        CHECK(!sshdAllows(host({{"denyusers", {"bob"}}}), bob));
        CHECK(!sshdAllows(host({{"denygroups", {"wheel"}}}), alice));
        bool conditional = false;
        CHECK(sshdAllows(host({{"allowusers", {"bob@10.0.0.*"}}}), bob, &conditional) && conditional);
        auto r = assessAccount(host({{"allowusers", {"bob@10.0.0.*"}}}), bob);
        CHECK(r.sshLogin == "password + key (from some addresses)");
        r = assessAccount(host({{"allowgroups", {"wheel"}}}), bob);
        CHECK(!r.sshKey && !r.sshPassword && r.canLogIn);  // console still works
        CHECK(hasNote(r, AccountSeverity::Info, "Allow/Deny lists refuse it"));
    }

    // Old and expired passwords.
    {
        LoginAccount a = account("carol", 1005, "set");
        a.changed = kNow - 400 * kDay;
        a.passwordExpires = kNow - kDay;
        const auto r = assessAccount(host(), a);
        CHECK(hasNote(r, AccountSeverity::Info, "password unchanged since 2025-11-01"));
        CHECK(hasNote(r, AccountSeverity::Info, "password expired 2026-12-05"));
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
