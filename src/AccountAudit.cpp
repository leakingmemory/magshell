// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "AccountAudit.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <map>
#include <sstream>

using nlohmann::json;

namespace magshell {

namespace {

std::optional<long long> optionalNumber(const json& j, const char* key) {
    if (!j.contains(key) || !j[key].is_number()) return std::nullopt;
    return j[key].get<long long>();
}

// The last value sshd -T printed for a keyword, lower case; `fallback` if none.
std::string setting(const HostAccounts& host, const std::string& key, const std::string& fallback) {
    const auto it = host.sshd.find(key);
    if (it == host.sshd.end() || it->second.empty()) return fallback;
    std::string v = it->second.back();
    std::transform(v.begin(), v.end(), v.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return v;
}

// All words of a list keyword (sshd -T may print one line per entry or several per line).
std::vector<std::string> words(const HostAccounts& host, const std::string& key) {
    std::vector<std::string> out;
    const auto it = host.sshd.find(key);
    if (it == host.sshd.end()) return out;
    for (const auto& line : it->second) {
        std::istringstream in(line);
        for (std::string w; in >> w;) out.push_back(w);
    }
    return out;
}

std::string day(long long epoch) {
    const long long days = epoch / 86400;
    // civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    long long z = days + 719468;
    const long long era = (z >= 0 ? z : z - 146096) / 146097;
    const long long doe = z - era * 146097;
    const long long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long long y = yoe + era * 400;
    const long long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    const long long mp = (5 * doy + 2) / 153;
    const long long d = doy - (153 * mp + 2) / 5 + 1;
    const long long m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
    char buf[48];
    std::snprintf(buf, sizeof buf, "%04lld-%02lld-%02lld", y, m, d);
    return buf;
}

}  // namespace

bool wildcardMatch(const std::string& pattern, const std::string& text) {
    std::size_t p = 0, t = 0, star = std::string::npos, mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p, ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

HostAccounts parseHostAccounts(const json& r) {
    HostAccounts h;
    h.now = r.value("now", 0LL);
    h.sshdSource = r.value("sshd_source", "");
    h.system = r.value("system", "");
    if (const auto it = r.find("sshd"); it != r.end() && it->is_object())
        for (const auto& [k, v] : it->items())
            for (const auto& line : v)
                if (line.is_string()) h.sshd[k].push_back(line.get<std::string>());
    const json accounts = r.value("accounts", json::array());
    for (const auto& a : accounts) {
        LoginAccount acc;
        acc.user = a.value("user", "");
        acc.uid = a.value("uid", -1LL);
        acc.gid = a.value("gid", -1LL);
        acc.gecos = a.value("gecos", "");
        acc.home = a.value("home", "");
        acc.shell = a.value("shell", "");
        acc.shellOk = a.value("shell_ok", false);
        acc.password = a.value("password", "unknown");
        acc.scheme = a.value("scheme", "");
        acc.lock = a.value("lock", "");
        acc.changed = optionalNumber(a, "changed");
        acc.passwordExpires = optionalNumber(a, "password_expires");
        acc.expires = optionalNumber(a, "expires");
        if (const auto g = a.find("groups"); g != a.end() && g->is_array())
            for (const auto& name : *g)
                if (name.is_string()) acc.groups.push_back(name.get<std::string>());
        acc.keys = a.value("keys", 0);
        h.accounts.push_back(std::move(acc));
    }
    return h;
}

bool sshdAllows(const HostAccounts& host, const LoginAccount& a, bool* conditional) {
    bool cond = false;
    // "user@host" patterns: only the user part can be checked here.
    auto userMatches = [&](const std::string& pattern) {
        const auto at = pattern.find('@');
        if (at == std::string::npos) return wildcardMatch(pattern, a.user);
        if (!wildcardMatch(pattern.substr(0, at), a.user)) return false;
        cond = true;
        return true;
    };
    auto inGroup = [&](const std::string& pattern) {
        return std::any_of(a.groups.begin(), a.groups.end(),
                           [&](const std::string& g) { return wildcardMatch(pattern, g); });
    };
    bool allowed = true;
    const auto denyUsers = words(host, "denyusers"), allowUsers = words(host, "allowusers");
    const auto denyGroups = words(host, "denygroups"), allowGroups = words(host, "allowgroups");
    // sshd's order: DenyUsers, AllowUsers, DenyGroups, AllowGroups.
    if (std::any_of(denyUsers.begin(), denyUsers.end(), [&](const auto& p) {
            const auto at = p.find('@');
            return at == std::string::npos ? wildcardMatch(p, a.user) : (cond = true, false);
        }))
        allowed = false;
    if (allowed && !allowUsers.empty() && std::none_of(allowUsers.begin(), allowUsers.end(), userMatches))
        allowed = false;
    if (allowed && std::any_of(denyGroups.begin(), denyGroups.end(), inGroup)) allowed = false;
    if (allowed && !allowGroups.empty() && std::none_of(allowGroups.begin(), allowGroups.end(), inGroup))
        allowed = false;
    if (conditional) *conditional = cond;
    return allowed;
}

AccountAssessment assessAccount(const HostAccounts& host, const LoginAccount& a) {
    AccountAssessment r;
    auto note = [&](AccountSeverity s, std::string text) {
        r.notes.push_back({s, std::move(text)});
        if (s > r.worst) r.worst = s;
    };
    r.systemAccount = a.uid != 0 && a.uid >= 0 && a.uid < 1000;
    r.expired = a.expires && host.now > 0 && *a.expires <= host.now;

    const bool usable = a.shellOk && !r.expired;
    bool conditional = false;
    const bool allowedBySshd = sshdAllows(host, a, &conditional);
    const bool root = a.uid == 0;
    const std::string permitRoot = setting(host, "permitrootlogin", "prohibit-password");
    const bool pam = setting(host, "usepam", "no") == "yes";
    const bool passwordAuth = setting(host, "passwordauthentication", "yes") == "yes" ||
                              (pam && (setting(host, "kbdinteractiveauthentication", "yes") == "yes"));
    const bool pubkeyAuth = setting(host, "pubkeyauthentication", "yes") == "yes";
    const bool emptyAllowed = setting(host, "permitemptypasswords", "no") == "yes";

    const bool hasPassword = a.password == "set" || (a.password == "empty" && emptyAllowed);
    r.sshPassword = usable && allowedBySshd && passwordAuth && hasPassword && (!root || permitRoot == "yes");
    // A FreeBSD "*LOCKED*" account refuses every kind of login; a Linux "!" lock
    // stops keys too unless PAM handles the account check.
    const bool keyLocked = a.lock == "*LOCKED*" || (a.lock == "!" && !pam);
    const bool rootKeys = permitRoot == "yes" || permitRoot == "prohibit-password" ||
                          permitRoot == "without-password" || permitRoot == "forced-commands-only";
    r.sshKey = usable && allowedBySshd && pubkeyAuth && a.keys > 0 && !keyLocked && (!root || rootKeys);
    r.canLogIn = usable && (a.password == "set" || a.password == "empty" || r.sshKey);

    if (r.sshPassword && r.sshKey) r.sshLogin = "password + key";
    else if (r.sshKey) r.sshLogin = "key";
    else if (r.sshPassword) r.sshLogin = "password";
    else r.sshLogin = "no";
    if (r.sshKey && root && permitRoot == "forced-commands-only") r.sshLogin += " (forced commands only)";
    if ((r.sshKey || r.sshPassword) && conditional) r.sshLogin += " (from some addresses)";

    // Problems first.
    if (a.password == "empty")
        note(AccountSeverity::Fail, std::string("empty password: anyone can log in") +
                                        (a.shellOk ? " on the console" : "") + (emptyAllowed ? " and over ssh" : ""));
    if (a.password == "set" &&
        (a.scheme == "des" || a.scheme == "bsdi-des" || a.scheme == "md5" || a.scheme == "sun-md5" || a.scheme == "nthash"))
        note(AccountSeverity::Fail, "weak password hash (" + a.scheme + "): crackable offline");
    // A second uid 0 (FreeBSD ships toor) matters once it can be used.
    if (root && a.user != "root") {
        if (r.canLogIn || r.sshKey || a.password == "set" || a.password == "empty")
            note(AccountSeverity::Fail, "uid 0: a second superuser account, and it can be used");
        else
            note(AccountSeverity::Info, "uid 0, but disabled (FreeBSD ships toor so)");
    }
    if (root && r.sshPassword) note(AccountSeverity::Warn, "root can log in over ssh with a password");
    if (a.password == "set" && a.scheme == "sha1") note(AccountSeverity::Warn, "dated password hash (sha1)");
    if (r.expired) note(AccountSeverity::Info, "account expired " + day(*a.expires));
    if (a.keys > 0 && !a.shellOk)
        note(AccountSeverity::Info, std::to_string(a.keys) + (a.keys == 1 ? " key" : " keys") +
                                        ", but the shell refuses logins");
    if (a.keys > 0 && keyLocked) note(AccountSeverity::Info, "locked: its keys can't be used");
    if (a.keys > 0 && a.shellOk && !allowedBySshd) note(AccountSeverity::Info, "sshd's Allow/Deny lists refuse it");
    if (a.password == "set" && a.changed && host.now > 0 && host.now - *a.changed > 365LL * 86400)
        note(AccountSeverity::Info, "password unchanged since " + day(*a.changed));
    if (a.password == "set" && a.passwordExpires && host.now > 0 && *a.passwordExpires <= host.now)
        note(AccountSeverity::Info, "password expired " + day(*a.passwordExpires));
    return r;
}

}  // namespace magshell
