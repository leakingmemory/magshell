// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Inventory.h"

#include "ChildProcess.h"  // homeDirectory, hostSystemPath

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <sstream>

namespace fs = std::filesystem;

namespace magshell {

namespace {

const std::string kAll = "all";
const std::string kUngrouped = "ungrouped";

std::string trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

std::string unquote(const std::string& s) {
    if (s.size() >= 2 && (s.front() == '"' || s.front() == '\'') && s.back() == s.front())
        return s.substr(1, s.size() - 2);
    return s;
}

bool isYamlOrJson(const fs::path& p) {
    const std::string ext = p.extension().string();
    return ext == ".yml" || ext == ".yaml" || ext == ".json";
}

}  // namespace

bool isIgnoredInventoryFile(const fs::path& p) {
    const std::string name = p.filename().string();
    if (name.empty() || name[0] == '.' || name.back() == '~') return true;
    static const std::set<std::string> ignoredExt = {".orig", ".ini.bak", ".cfg", ".retry",
                                                     ".pyc", ".pyo", ".swp", ".bak"};
    return ignoredExt.count(p.extension().string()) > 0;
}

std::vector<std::string> splitArgs(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    bool inToken = false;
    char quote = 0;
    for (std::size_t i = 0; i < line.size(); ++i) {
        const char c = line[i];
        if (quote) {
            if (c == '\\' && i + 1 < line.size()) {
                cur += line[++i];
            } else if (c == quote) {
                quote = 0;
            } else {
                cur += c;
            }
        } else if (c == '"' || c == '\'') {
            quote = c;
            inToken = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (inToken) {
                out.push_back(cur);
                cur.clear();
                inToken = false;
            }
        } else if (c == '#' && !inToken) {
            break;
        } else {
            cur += c;
            inToken = true;
        }
    }
    if (inToken) out.push_back(cur);
    return out;
}

std::string expandUser(const std::string& p) {
    if (!p.empty() && p[0] == '~') {
        if (const std::string home = homeDirectory(); !home.empty()) return home + p.substr(1);
    }
    return p;
}

std::vector<std::string> Inventory::expandHostPattern(const std::string& pattern) {
    const auto open = pattern.find('[');
    const auto close = pattern.find(']', open == std::string::npos ? 0 : open);
    if (open == std::string::npos || close == std::string::npos) return {pattern};

    const std::string head = pattern.substr(0, open);
    const std::string range = pattern.substr(open + 1, close - open - 1);
    const std::string tail = pattern.substr(close + 1);

    // range is "start:end" or "start:end:step"
    std::vector<std::string> parts;
    std::stringstream ss(range);
    for (std::string part; std::getline(ss, part, ':');) parts.push_back(part);
    if (parts.size() < 2 || parts.size() > 3 || parts[0].empty() || parts[1].empty())
        return {pattern};

    int step = 1;
    if (parts.size() == 3) {
        try {
            step = std::stoi(parts[2]);
        } catch (...) {
            return {pattern};
        }
        if (step <= 0) return {pattern};
    }

    std::vector<std::string> middles;
    const auto& a = parts[0];
    const auto& b = parts[1];
    const bool numeric = std::all_of(a.begin(), a.end(), ::isdigit) &&
                         std::all_of(b.begin(), b.end(), ::isdigit);
    if (numeric) {
        const long lo = std::stol(a), hi = std::stol(b);
        // Zero-padding applies when the start has a leading zero, e.g. [01:10].
        const std::size_t width = (a.size() > 1 && a[0] == '0') ? a.size() : 0;
        for (long n = lo; n <= hi; n += step) {
            std::string s = std::to_string(n);
            if (s.size() < width) s.insert(0, width - s.size(), '0');
            middles.push_back(s);
        }
    } else if (a.size() == 1 && b.size() == 1 && std::isalpha(static_cast<unsigned char>(a[0])) &&
               std::isalpha(static_cast<unsigned char>(b[0]))) {
        for (char c = a[0]; c <= b[0]; c = static_cast<char>(c + step)) middles.emplace_back(1, c);
    } else {
        return {pattern};
    }

    // The tail may contain further ranges.
    std::vector<std::string> out;
    const auto tails = expandHostPattern(tail);
    for (const auto& m : middles)
        for (const auto& t : tails) out.push_back(head + m + t);
    return out;
}

Group& Inventory::ensureGroup(const std::string& name) {
    auto [it, inserted] = groups_.try_emplace(name);
    if (inserted) {
        it->second.name = name;
        groupOrder_.push_back(name);
    }
    return it->second;
}

void Inventory::addHost(const std::string& groupName, const std::string& host,
                        const VarMap& vars) {
    auto& hv = hostVars_[host];
    for (const auto& [k, v] : vars) hv[k] = v;

    if (groupName == kUngrouped) {
        if (std::find(ungrouped_.begin(), ungrouped_.end(), host) == ungrouped_.end())
            ungrouped_.push_back(host);
        return;
    }
    groupedHosts_.insert(host);
    auto& g = ensureGroup(groupName);
    if (std::find(g.hosts.begin(), g.hosts.end(), host) == g.hosts.end()) g.hosts.push_back(host);
}

void Inventory::parseIni(const std::string& text, const std::string& source) {
    enum class Section { Hosts, Children, Vars };
    Section section = Section::Hosts;
    std::string current = kUngrouped;

    std::istringstream in(text);
    std::string raw;
    int lineNo = 0;
    while (std::getline(in, raw)) {
        ++lineNo;
        const std::string line = trim(raw);
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;

        auto warn = [&](const std::string& msg) {
            warnings_.push_back(source + ":" + std::to_string(lineNo) + ": " + msg);
        };

        if (line.front() == '[' && line.back() == ']') {
            std::string header = trim(line.substr(1, line.size() - 2));
            section = Section::Hosts;
            if (const auto colon = header.rfind(':'); colon != std::string::npos) {
                const std::string kind = header.substr(colon + 1);
                if (kind == "children") {
                    section = Section::Children;
                    header.resize(colon);
                } else if (kind == "vars") {
                    section = Section::Vars;
                    header.resize(colon);
                }
            }
            current = header;
            if (current != kAll && current != kUngrouped) ensureGroup(current);
            continue;
        }

        switch (section) {
        case Section::Hosts: {
            const auto tokens = splitArgs(line);
            if (tokens.empty()) break;
            VarMap vars;
            for (std::size_t i = 1; i < tokens.size(); ++i) {
                const auto eq = tokens[i].find('=');
                if (eq == std::string::npos) {
                    warn("ignoring malformed host variable '" + tokens[i] + "'");
                    continue;
                }
                vars[tokens[i].substr(0, eq)] = tokens[i].substr(eq + 1);
            }
            const std::string target = current == kAll ? kUngrouped : current;
            for (const auto& host : expandHostPattern(tokens[0])) addHost(target, host, vars);
            break;
        }
        case Section::Children: {
            const auto tokens = splitArgs(line);
            if (tokens.empty()) break;
            const std::string& child = tokens[0];
            if (current == kAll) {
                ensureGroup(child);  // already implicitly under "all"
                break;
            }
            ensureGroup(child);
            auto& g = ensureGroup(current);
            if (std::find(g.children.begin(), g.children.end(), child) == g.children.end())
                g.children.push_back(child);
            break;
        }
        case Section::Vars: {
            const auto eq = line.find('=');
            if (eq == std::string::npos) {
                warn("ignoring malformed group variable '" + line + "'");
                break;
            }
            const std::string key = trim(line.substr(0, eq));
            const std::string value = unquote(trim(line.substr(eq + 1)));
            if (current == kAll)
                allVars_[key] = value;
            else if (current == kUngrouped)
                ungroupedVars_[key] = value;
            else
                ensureGroup(current).vars[key] = value;
            break;
        }
        }
    }
}

bool Inventory::load(const fs::path& path) {
    std::error_code ec;
    std::vector<fs::path> files;
    if (fs::is_directory(path, ec)) {
        for (const auto& entry : fs::directory_iterator(path, ec)) {
            if (entry.is_regular_file(ec) && !isIgnoredInventoryFile(entry.path()))
                files.push_back(entry.path());
        }
        std::sort(files.begin(), files.end());
    } else if (fs::exists(path, ec)) {
        files.push_back(path);
    } else {
        warnings_.push_back(path.string() + ": no such file or directory");
        return false;
    }

    bool loadedAny = false;
    for (const auto& f : files) {
        if (isYamlOrJson(f)) {
            warnings_.push_back(f.string() + ": YAML/JSON inventories are not supported yet");
            continue;
        }
        std::ifstream in(f);
        if (!in) {
            warnings_.push_back(f.string() + ": cannot open file");
            continue;
        }
        std::stringstream buf;
        buf << in.rdbuf();
        parseIni(buf.str(), f.string());
        loadedAny = true;
    }
    return loadedAny;
}

std::vector<std::string> Inventory::topLevelGroups() const {
    std::set<std::string> isChild;
    for (const auto& [name, g] : groups_)
        for (const auto& c : g.children) isChild.insert(c);

    std::vector<std::string> out;
    for (const auto& name : groupOrder_)
        if (!isChild.count(name)) out.push_back(name);

    bool hasUngrouped = false;
    for (const auto& h : ungrouped_)
        if (!groupedHosts_.count(h)) hasUngrouped = true;
    if (hasUngrouped) out.push_back(kUngrouped);
    return out;
}

const Group* Inventory::group(const std::string& name) const {
    if (name == kUngrouped) {
        // Built on demand: hosts that never landed in a real group.
        static thread_local Group ungrouped;
        ungrouped = Group{kUngrouped, {}, {}, {}};
        for (const auto& h : ungrouped_)
            if (!groupedHosts_.count(h)) ungrouped.hosts.push_back(h);
        return &ungrouped;
    }
    const auto it = groups_.find(name);
    return it == groups_.end() ? nullptr : &it->second;
}

const VarMap* Inventory::hostVars(const std::string& host) const {
    const auto it = hostVars_.find(host);
    return it == hostVars_.end() ? nullptr : &it->second;
}

VarMap Inventory::effectiveVars(const std::string& host) const {
    std::map<std::string, std::vector<std::string>> parents;
    for (const auto& [name, g] : groups_)
        for (const auto& c : g.children) parents[c].push_back(name);

    // Every group the host belongs to, directly or through child groups.
    std::set<std::string> member;
    std::vector<std::string> stack;
    for (const auto& [name, g] : groups_)
        if (std::find(g.hosts.begin(), g.hosts.end(), host) != g.hosts.end()) stack.push_back(name);
    while (!stack.empty()) {
        const std::string name = stack.back();
        stack.pop_back();
        if (!member.insert(name).second) continue;
        for (const auto& p : parents[name]) stack.push_back(p);
    }

    // Depth = longest path from "all"; deeper groups override shallower ones.
    std::map<std::string, int> depth;
    std::set<std::string> visiting;
    std::function<int(const std::string&)> depthOf = [&](const std::string& name) -> int {
        if (const auto it = depth.find(name); it != depth.end()) return it->second;
        if (!visiting.insert(name).second) return 0;  // cycle
        int d = 1;
        for (const auto& p : parents[name]) d = std::max(d, depthOf(p) + 1);
        visiting.erase(name);
        return depth[name] = d;
    };
    std::vector<std::string> ordered(member.begin(), member.end());
    std::stable_sort(ordered.begin(), ordered.end(), [&](const auto& a, const auto& b) {
        return depthOf(a) < depthOf(b);
    });

    VarMap result = allVars_;
    if (!groupedHosts_.count(host))
        for (const auto& [k, v] : ungroupedVars_) result[k] = v;
    for (const auto& name : ordered)
        for (const auto& [k, v] : groups_.at(name).vars) result[k] = v;
    if (const auto it = hostVars_.find(host); it != hostVars_.end())
        for (const auto& [k, v] : it->second) result[k] = v;
    return result;
}

std::size_t Inventory::groupCount() const { return groups_.size(); }

fs::path defaultInventoryPath() {
    if (const char* env = std::getenv("ANSIBLE_INVENTORY"); env && *env) {
        std::string first = env;
        first = trim(first.substr(0, first.find(',')));
        if (!first.empty()) return expandUser(first);
    }

    std::vector<fs::path> configs;
    if (const char* cfg = std::getenv("ANSIBLE_CONFIG"); cfg && *cfg) configs.emplace_back(expandUser(cfg));
    configs.emplace_back("ansible.cfg");
    configs.emplace_back(expandUser("~/.ansible.cfg"));
    configs.emplace_back(hostSystemPath("/etc/ansible/ansible.cfg"));

    for (const auto& cfg : configs) {
        std::ifstream in(cfg);
        if (!in) continue;
        // Ansible uses the first config file it finds, even if it lacks `inventory`.
        bool inDefaults = false;
        for (std::string raw; std::getline(in, raw);) {
            const std::string line = trim(raw);
            if (line.empty() || line[0] == '#' || line[0] == ';') continue;
            if (line.front() == '[') {
                inDefaults = line == "[defaults]";
                continue;
            }
            if (!inDefaults) continue;
            const auto eq = line.find('=');
            if (eq == std::string::npos || trim(line.substr(0, eq)) != "inventory") continue;
            std::string value = trim(line.substr(eq + 1));
            value = trim(value.substr(0, value.find(',')));
            if (value.empty()) break;
            fs::path p = expandUser(value);
            if (p.is_relative()) p = cfg.parent_path() / p;  // relative to the config file
            return hostSystemPath(p.string());
        }
        break;
    }
    return hostSystemPath("/etc/ansible/hosts");
}

}  // namespace magshell
