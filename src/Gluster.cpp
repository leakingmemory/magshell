// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Gluster.h"

#include <algorithm>
#include <ctime>
#include <map>
#include <set>

using nlohmann::json;

namespace magshell {

namespace {

std::string text(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return "";
    if (it->is_string()) return it->get<std::string>();
    return it->dump();
}

std::optional<std::uint64_t> number(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || !it->is_number()) return std::nullopt;
    const double v = it->get<double>();
    return v < 0 ? std::nullopt : std::optional<std::uint64_t>(static_cast<std::uint64_t>(v));
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string shortName(const std::string& s) { return s.substr(0, s.find('.')); }

void addDetail(GlusterNode& n, const std::string& d) {
    if (d.empty()) return;
    if (!n.detail.empty()) n.detail += "; ";
    n.detail += d;
}

void raise(GlusterNode& n, StorageSeverity s) {
    if (s > n.severity) n.severity = s;
}

void usage(GlusterNode& n, const json& j) {
    n.size = number(j, "size");
    n.used = number(j, "used");
    n.avail = number(j, "avail");
    StorageNode s;
    s.used = n.used;
    s.avail = n.avail;
    if (const auto u = s.usage()) {
        if (*u >= 0.95) raise(n, StorageSeverity::Fail);
        else if (*u >= 0.85) raise(n, StorageSeverity::Warn);
    }
}

struct Brick {
    std::string server;  // as gluster names it
    std::string path;
    bool arbiter = false;
    std::string inventory;  // the inventory host it is on
};

struct Volume {
    std::string name;
    std::string type, status, layout, id;
    std::size_t options = 0;
    bool fromCli = false;  // from `gluster volume info`, not only glusterd's directories
    std::vector<Brick> bricks;
    std::set<std::string> servers;  // inventory hosts with a brick, or lower-case brick server names
    std::vector<GlusterNode> clients;
    // Entries that can't be read through a mount, or gluster lists as split-brain:
    // path -> what was seen, and by whom.
    std::map<std::string, std::pair<std::string, std::set<std::string>>> damaged;
};

class Builder {
public:
    explicit Builder(const std::vector<std::pair<std::string, json>>& hosts) : hosts_(hosts) {}

    GlusterReport build() {
        GlusterReport report;
        identify();
        for (const auto& [host, r] : hosts_)
            if (r.contains("server") || !r.value("mounts", json::array()).empty()) ++report.involved;
        volumes();
        runtime();
        clients();

        std::set<std::string> names;
        for (const auto& v : volumes_) names.insert(v.name);
        for (auto& v : volumes_) report.sections.push_back(volumeNode(v, names));
        if (auto s = servers(); !s.children.empty()) report.sections.push_back(std::move(s));
        if (!needSuperuser_.empty()) {
            std::string list;
            for (const auto& h : needSuperuser_) list += (list.empty() ? "" : ", ") + h;
            report.notes.push_back("brick status, peers and heal need a superuser connection to " + list);
        }
        for (const auto& n : notes_) report.notes.push_back(n);
        return report;
    }

private:
    // Which inventory host has an address, or a name.
    void identify() {
        for (const auto& [host, r] : hosts_) {
            for (const auto& a : r.value("addresses", json::array()))
                if (a.is_string()) addrOwner_.emplace(a.get<std::string>(), host);
            for (const std::string& n : {host, text(r, "hostname")}) {
                if (n.empty() || lower(n) == "localhost") continue;
                nameOwner_.emplace(lower(n), host);
                nameOwner_.emplace(lower(shortName(n)), host);
            }
        }
    }

    // The inventory host a name stands for, as `resolved` (the reporter's view) has it.
    std::string owner(const std::string& name, const json& resolved) const {
        if (const auto r = resolved.find(name); r != resolved.end() && r->is_array())
            for (const auto& a : *r)
                if (const auto o = addrOwner_.find(a.get<std::string>()); o != addrOwner_.end()) return o->second;
        if (const auto o = addrOwner_.find(name); o != addrOwner_.end()) return o->second;  // an address itself
        if (const auto o = nameOwner_.find(lower(name)); o != nameOwner_.end()) return o->second;
        if (const auto o = nameOwner_.find(lower(shortName(name))); o != nameOwner_.end()) return o->second;
        return "";
    }

    Volume* volumeFor(const std::string& name, const std::set<std::string>& servers) {
        for (auto& v : volumes_) {
            if (v.name != name) continue;
            for (const auto& s : servers)
                if (v.servers.count(s)) return &v;
        }
        return nullptr;
    }

    std::string serverKey(const Brick& b) const { return b.inventory.empty() ? lower(b.server) : b.inventory; }

    void volumes() {
        // The CLI's view first: it has the type, status and exact paths.
        for (bool cli : {true, false})
            for (const auto& [host, r] : hosts_) {
                const auto sv = r.find("server");
                if (sv == r.end()) continue;
                const json resolved = sv->value("resolved", json::object());
                const json list = cli ? sv->value("volumes", json::array()) : sv->value("layout", json::array());
                for (const auto& v : list) {
                    std::vector<Brick> bricks;
                    std::set<std::string> servers;
                    for (const auto& b : v.value("bricks", json::array())) {
                        Brick brick{text(b, "host"), text(b, "path"), b.value("arbiter", false), ""};
                        brick.inventory = owner(brick.server, resolved);
                        servers.insert(serverKey(brick));
                        bricks.push_back(std::move(brick));
                    }
                    Volume* existing = volumeFor(text(v, "name"), servers);
                    if (existing && (existing->fromCli || !cli)) continue;  // already known as well
                    if (!existing) {
                        volumes_.emplace_back();
                        existing = &volumes_.back();
                    }
                    Volume& vol = *existing;
                    vol.name = text(v, "name");
                    vol.bricks = std::move(bricks);
                    vol.servers = std::move(servers);
                    if (cli) {
                        vol.fromCli = true;
                        vol.type = text(v, "type");
                        vol.status = text(v, "status");
                        vol.layout = text(v, "layout");
                        vol.id = text(v, "id");
                        vol.options = v.value("options", json::object()).size();
                    }
                }
            }
    }

    struct Runtime {
        std::optional<bool> online;  // from `gluster volume status`
        std::string port, pid;
        bool processSeen = false;    // its glusterfsd runs on its host
        json usage;
        std::string heal;
        StorageSeverity healSeverity = StorageSeverity::Ok;
    };

    static std::string key(const std::string& volume, const std::string& server, const std::string& path) {
        return volume + "|" + lower(server) + "|" + path;
    }

    void runtime() {
        for (const auto& [host, r] : hosts_) {
            const auto sv = r.find("server");
            if (sv == r.end()) continue;
            servers_.push_back(host);
            if (r.value("errors", json::object()).contains("gluster")) needSuperuser_.insert(host);
            for (const auto& b : sv->value("bricks", json::array())) {
                Runtime& rt = runtime_[key(text(b, "volume"), text(b, "host"), text(b, "path"))];
                rt.processSeen = true;
                if (rt.port.empty()) rt.port = text(b, "port");
                if (rt.pid.empty()) rt.pid = text(b, "pid");
                rt.usage = b;
                // So a brick known only by a path from directory names still finds it.
                processOn_[host].insert(text(b, "volume") + "|" + text(b, "path"));
            }
            for (const auto& v : sv->value("status", json::array()))
                for (const auto& p : v.value("processes", json::array())) {
                    if (text(p, "kind") != "brick") continue;
                    Runtime& rt = runtime_[key(text(v, "name"), text(p, "host"), text(p, "path"))];
                    rt.online = p.value("online", false);
                    if (const std::string port = text(p, "port"); port != "N/A") rt.port = port;
                    if (const std::string pid = text(p, "pid"); pid != "N/A") rt.pid = pid;
                }
            const json splitBrain = sv->value("split_brain", json::object());
            for (const auto& [vol, bricks] : splitBrain.items())
                for (const auto& b : bricks)
                    for (const auto& e : b.value("entries", json::array()))
                        splitBrain_[vol][e.get<std::string>()].insert(text(b, "host"));
            const json heal = sv->value("heal", json::object());
            for (const auto& [vol, bricks] : heal.items())
                for (const auto& b : bricks) {
                    Runtime& rt = runtime_[key(vol, text(b, "host"), text(b, "path"))];
                    const auto pending = b.find("pending"), split = b.find("split_brain");
                    std::string h;
                    if (pending != b.end() && pending->is_number() && pending->get<long long>() > 0) {
                        h = pending->dump() + " pending heal";
                        rt.healSeverity = std::max(rt.healSeverity, StorageSeverity::Warn);
                    }
                    if (split != b.end() && split->is_number() && split->get<long long>() > 0) {
                        h += (h.empty() ? "" : ", ") + split->dump() + " in split-brain";
                        rt.healSeverity = StorageSeverity::Fail;
                    }
                    if (const std::string st = text(b, "status"); !st.empty() && st != "Connected") {
                        h += (h.empty() ? "" : ", ") + st;
                        rt.healSeverity = StorageSeverity::Fail;
                    }
                    rt.heal = h;
                }
        }
    }

    void clients() {
        for (const auto& [host, r] : hosts_)
            for (const auto& m : r.value("mounts", json::array())) {
                const json resolved = m.value("resolved", json::object());
                const std::string volName = text(m, "volume");
                GlusterNode c;
                c.name = host;
                c.kind = "client mount";
                c.target = text(m, "target");
                c.state = m.contains("error") ? text(m, "error") : "mounted";
                std::set<std::string> servers;
                std::vector<std::string> via;
                std::string first;
                const json primary = m.value("servers", json::array());
                const json backup = m.value("backup_servers", json::array());
                for (const json* list : {&primary, &backup})
                    if (list->is_array())
                        for (const auto& s : *list) {
                            const std::string name = s.get<std::string>();
                            const std::string inv = owner(name, resolved);
                            servers.insert(inv.empty() ? lower(name) : inv);
                            if (first.empty()) first = inv;
                            std::string addrs;
                            if (const auto a = resolved.find(name); a != resolved.end() && a->is_array())
                                for (const auto& ad : *a) addrs += (addrs.empty() ? "" : ", ") + ad.get<std::string>();
                            via.push_back(name + (addrs.empty() ? " (doesn't resolve)" : " = " + addrs) +
                                          (list == &backup ? " (backup)" : ""));
                        }
                c.host = first;
                addDetail(c, "at " + text(m, "target"));
                std::string v;
                for (const auto& s : via) v += (v.empty() ? "" : ", ") + s;
                addDetail(c, "via " + v);
                if (m.contains("error")) raise(c, StorageSeverity::Fail);
                else usage(c, m);
                std::vector<std::pair<std::string, std::string>> bad;
                const json entries = m.value("entries", json::object());
                for (const auto& p : entries.value("problems", json::array()))
                    bad.emplace_back("/" + text(p, "name"), text(p, "error"));
                if (!bad.empty()) {
                    addDetail(c, std::to_string(bad.size()) + " entr" + (bad.size() == 1 ? "y" : "ies") +
                                     " can't be read");
                    raise(c, StorageSeverity::Fail);
                }
                if (entries.contains("incomplete")) addDetail(c, text(entries, "incomplete"));

                Volume* vol = volumeFor(volName, servers);
                if (!vol) {
                    // A volume no host in the selection serves (as far as could be read).
                    Volume orphan;
                    orphan.name = volName;
                    orphan.servers = servers;
                    volumes_.push_back(std::move(orphan));
                    vol = &volumes_.back();
                }
                for (const auto& [path, error] : bad) {
                    auto& d = vol->damaged[path];
                    if (d.first.empty()) d.first = error;
                    d.second.insert(host);
                }
                vol->clients.push_back(std::move(c));
            }
    }

    GlusterNode volumeNode(Volume& v, const std::set<std::string>&) {
        GlusterNode n;
        n.name = v.name;
        n.volume = v.name;
        n.bricksInOrder = v.fromCli;
        n.kind = v.type.empty() ? "volume" : v.type + (v.layout.empty() ? "" : " " + v.layout);
        n.state = v.status;
        if (!v.status.empty() && v.status != "Started") raise(n, StorageSeverity::Fail);
        if (v.bricks.empty()) {
            std::string servers;
            for (const auto& s : v.servers) servers += (servers.empty() ? "" : ", ") + s;
            addDetail(n, "served by " + servers + ", which wasn't read: add it to the selection (as superuser for "
                                                  "the details)");
        } else if (!v.fromCli) {
            addDetail(n, "bricks from glusterd's files; a superuser connection shows type, status and brick health");
        }
        if (v.options) addDetail(n, std::to_string(v.options) + " options set");
        // The volume's capacity is what its clients see.
        for (const auto& c : v.clients)
            if (c.size) {
                n.size = c.size, n.used = c.used, n.avail = c.avail;
                break;
            }

        if (!v.bricks.empty()) {
            GlusterNode bricks;
            bricks.name = "bricks";
            bricks.kind = std::to_string(v.bricks.size()) + " brick" + (v.bricks.size() == 1 ? "" : "s");
            for (const auto& b : v.bricks) {
                GlusterNode bn;
                bn.name = b.server + ":" + b.path;
                bn.kind = b.arbiter ? "arbiter brick" : "brick";
                bn.host = b.inventory;
                const auto rt = runtime_.find(key(v.name, b.server, b.path));
                const bool serverRead = !b.inventory.empty() &&
                                        std::find(servers_.begin(), servers_.end(), b.inventory) != servers_.end();
                bool running = rt != runtime_.end() && rt->second.processSeen;
                if (!running && serverRead) running = processOn_[b.inventory].count(v.name + "|" + b.path) > 0;
                if (rt != runtime_.end() && rt->second.online) {
                    bn.state = *rt->second.online ? "online" : "offline";
                    if (!*rt->second.online) raise(bn, StorageSeverity::Fail);
                } else if (serverRead) {
                    bn.state = running ? "running" : "not running";
                    if (!running && (v.status.empty() || v.status == "Started")) raise(bn, StorageSeverity::Fail);
                } else if (b.inventory.empty()) {
                    addDetail(bn, "on a host not in the inventory selection");
                } else {
                    addDetail(bn, b.inventory + " wasn't read");
                }
                if (rt != runtime_.end()) {
                    if (!rt->second.port.empty() && rt->second.port != "0") addDetail(bn, "port " + rt->second.port);
                    if (!rt->second.usage.is_null()) usage(bn, rt->second.usage);
                    addDetail(bn, rt->second.heal);
                    raise(bn, rt->second.healSeverity);
                }
                raise(bricks, bn.severity);
                bricks.children.push_back(std::move(bn));
            }
            raise(n, bricks.severity);
            n.children.push_back(std::move(bricks));
        }
        // Gluster's own split-brain list (with root on a server), with what the clients saw.
        if (const auto sb = splitBrain_.find(v.name); sb != splitBrain_.end())
            for (const auto& [entry, bricks] : sb->second) {
                auto& d = v.damaged[entry];
                std::string by;
                for (const auto& b : bricks) by += (by.empty() ? "" : ", ") + b;
                d.first = d.first.empty() ? "split-brain (listed by " + by + ")"
                                          : d.first + "; split-brain (listed by " + by + ")";
            }
        if (!v.damaged.empty()) {
            GlusterNode damaged;
            damaged.name = "damaged entries";
            damaged.kind = std::to_string(v.damaged.size()) + " entr" + (v.damaged.size() == 1 ? "y" : "ies");
            damaged.volume = v.name;
            for (const auto& [path, seen] : v.damaged) {
                GlusterNode e;
                e.name = path;
                e.kind = path.rfind("<gfid:", 0) == 0 ? "entry (gfid only)" : "entry";
                e.state = seen.first;
                e.volume = v.name;
                if (path.rfind("<gfid:", 0) != 0) e.entry = path;
                if (!seen.second.empty()) {
                    std::string by;
                    for (const auto& h : seen.second) by += (by.empty() ? "" : ", ") + h;
                    addDetail(e, "seen by " + by);
                }
                addDetail(e, "Investigate compares the bricks' copies");
                raise(e, StorageSeverity::Fail);
                raise(damaged, e.severity);
                damaged.children.push_back(std::move(e));
            }
            raise(n, damaged.severity);
            n.children.push_back(std::move(damaged));
        }
        if (!v.clients.empty()) {
            GlusterNode clients;
            clients.name = "clients";
            clients.kind = std::to_string(v.clients.size()) + " mount" + (v.clients.size() == 1 ? "" : "s");
            for (auto& c : v.clients) {
                raise(clients, c.severity);
                clients.children.push_back(std::move(c));
            }
            raise(n, clients.severity);
            n.children.push_back(std::move(clients));
        }
        return n;
    }

    GlusterNode servers() {
        GlusterNode s;
        s.name = "servers";
        for (const auto& [host, r] : hosts_) {
            const auto sv = r.find("server");
            if (sv == r.end()) continue;
            GlusterNode n;
            n.name = host;
            n.kind = "glusterd";
            n.host = host;
            n.state = sv->value("glusterd", false) ? "running" : "not running";
            if (n.state == "not running") raise(n, StorageSeverity::Fail);
            const json resolved = sv->value("resolved", json::object());
            const auto peers = sv->find("peers");
            if (peers == sv->end()) addDetail(n, "peers need a superuser connection");
            else
                for (const auto& p : *peers) {
                    GlusterNode pn;
                    pn.name = text(p, "hostname");
                    pn.kind = "peer";
                    pn.host = owner(pn.name, resolved);
                    pn.state = text(p, "state");
                    if (pn.state.find("Connected") == std::string::npos || pn.state.find("Disconnected") != std::string::npos)
                        raise(pn, StorageSeverity::Fail);
                    std::string others;
                    for (const auto& o : p.value("other_names", json::array()))
                        others += (others.empty() ? "" : ", ") + o.get<std::string>();
                    if (!others.empty()) addDetail(pn, "also " + others);
                    if (pn.host.empty()) addDetail(pn, "not in the inventory selection");
                    raise(n, pn.severity);
                    n.children.push_back(std::move(pn));
                }
            raise(s, n.severity);
            s.children.push_back(std::move(n));
        }
        s.kind = std::to_string(s.children.size()) + " server" + (s.children.size() == 1 ? "" : "s");
        return s;
    }

    const std::vector<std::pair<std::string, json>>& hosts_;
    std::map<std::string, std::string> addrOwner_, nameOwner_;
    std::vector<Volume> volumes_;
    std::map<std::string, Runtime> runtime_;
    std::map<std::string, std::set<std::string>> processOn_;  // host -> "volume|path" of its brick processes
    std::vector<std::string> servers_;
    std::set<std::string> needSuperuser_;
    std::map<std::string, std::map<std::string, std::set<std::string>>> splitBrain_;  // volume -> entry -> bricks
    std::vector<std::string> notes_;
};

}  // namespace

GlusterReport buildGlusterReport(const std::vector<std::pair<std::string, json>>& hosts) {
    return Builder(hosts).build();
}

std::vector<BrickVersion> parseBrickVersions(const std::string& inventoryHost, const json& r) {
    std::vector<BrickVersion> out;
    for (const auto& b : r.value("bricks", json::array())) {
        BrickVersion v;
        v.inventory = inventoryHost;
        v.server = text(b, "host");
        v.brick = text(b, "brick");
        v.running = b.value("running", false);
        v.exists = b.value("exists", false);
        v.root = r.value("root", false);
        v.type = text(b, "type");
        v.error = text(b, "error");
        v.incomplete = text(b, "incomplete");
        v.gfid = text(b, "gfid");
        v.mode = text(b, "mode");
        v.files = b.value("files", 0ull);
        v.dirs = b.value("dirs", 0ull);
        v.bytes = b.value("bytes", 0ull);
        v.unreadable = b.value("unreadable", 0ull);
        v.mtime = b.value("mtime", 0LL);
        v.newest = b.value("newest", 0LL);
        v.newestPath = text(b, "newest_path");
        const json afr = b.value("afr", json::object());
        for (const auto& [client, counts] : afr.items()) {
            std::vector<std::uint32_t> c;
            if (counts.is_array())
                for (const auto& n : counts)
                    if (n.is_number_unsigned()) c.push_back(n.get<std::uint32_t>());
            if (c.size() == 3) v.afr.emplace_back(client, std::move(c));
        }
        out.push_back(std::move(v));
    }
    return out;
}

std::string localTimeText(long long epoch) {
    if (epoch <= 0) return "";
    const std::time_t t = static_cast<std::time_t>(epoch);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", &tm);
    return buf;
}

std::vector<InspectFinding> compareBrickVersions(const std::vector<BrickVersion>& versions,
                                                 const std::vector<std::string>& brickOrder) {
    std::vector<InspectFinding> out;
    auto add = [&](StorageSeverity s, std::string t) { out.push_back({s, std::move(t)}); };
    std::vector<const BrickVersion*> present, missing;
    for (const auto& v : versions) {
        if (!v.error.empty()) add(StorageSeverity::Warn, v.name() + ": " + v.error);
        else (v.exists ? present : missing).push_back(&v);
    }
    if (present.empty()) {
        if (!missing.empty()) add(StorageSeverity::Warn, "no brick has it");
        return out;
    }
    for (const auto* v : missing) add(StorageSeverity::Fail, "missing on " + v->name());
    std::set<std::string> types, gfids;
    for (const auto* v : present) {
        types.insert(v->type);
        if (!v->gfid.empty()) gfids.insert(v->gfid);
    }
    if (types.size() > 1) add(StorageSeverity::Fail, "the bricks hold different kinds of entry under this name (type split-brain)");
    if (gfids.size() > 1)
        add(StorageSeverity::Fail, "the bricks hold different files under this name: their gfids differ (gfid split-brain)");

    // AFR: a brick's pending changes against another brick of the replica.
    auto brickName = [&](const std::string& client) {
        const auto dash = client.rfind("-client-");
        if (dash == std::string::npos || brickOrder.empty()) return client;
        const std::string index = client.substr(dash + 8);
        if (index.empty() || index.size() > 6 || index.find_first_not_of("0123456789") != std::string::npos)
            return client;
        const std::size_t i = static_cast<std::size_t>(std::stoul(index));
        return i < brickOrder.size() ? brickOrder[i] : client;
    };
    std::set<std::pair<std::string, std::string>> blames;  // (blamer, blamed)
    for (const auto* v : present)
        for (const auto& [client, counts] : v->afr) {
            if (counts.size() != 3 || (counts[0] == 0 && counts[1] == 0 && counts[2] == 0)) continue;
            const std::string blamed = brickName(client);
            if (blamed == v->name()) continue;
            std::string what;
            const char* kinds[] = {"data", "metadata", "entry"};
            for (int k = 0; k < 3; ++k)
                if (counts[k]) what += (what.empty() ? "" : ", ") + std::to_string(counts[k]) + " " + kinds[k];
            add(StorageSeverity::Warn, v->name() + " has changes " + blamed + " hasn't got (" + what + ")");
            blames.insert({v->name(), blamed});
        }
    for (const auto& [a, b] : blames)
        if (a < b && blames.count({b, a}))
            add(StorageSeverity::Fail, a + " and " + b + " each have changes the other hasn't: split-brain; "
                                                         "pick the copy to keep (gluster volume heal ... split-brain)");

    // Which copy changed last, and do they agree on contents.
    const BrickVersion* newest = present.front();
    bool same = true;
    for (const auto* v : present) {
        if (v->newest > newest->newest) newest = v;
        if (v->files != present.front()->files || v->dirs != present.front()->dirs ||
            v->bytes != present.front()->bytes)
            same = false;
    }
    if (present.size() > 1) {
        if (same) {
            add(StorageSeverity::Ok, "the copies have the same number of files and bytes");
        } else {
            add(StorageSeverity::Warn, "the copies differ in files or size");
        }
        for (const auto* v : present)
            if (newest->newest - v->newest > 3600)
                add(StorageSeverity::Warn, v->name() + " stopped changing " + localTimeText(v->newest) + ", " +
                                               std::to_string((newest->newest - v->newest + 43200) / 86400) +
                                               " days before " + newest->name());
    }
    bool partial = false, noRoot = false;
    for (const auto* v : present) {
        partial = partial || !v->incomplete.empty() || v->unreadable > 0;
        noRoot = noRoot || !v->root;
    }
    if (partial) add(StorageSeverity::Warn, "some copies couldn't be read in full: the counts are lower bounds");
    if (noRoot)
        add(StorageSeverity::Ok, "superuser connections to the servers also compare gfids and pending changes "
                                 "(the trusted.* attributes)");
    return out;
}

}  // namespace magshell
