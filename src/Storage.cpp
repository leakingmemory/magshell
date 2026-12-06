// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Storage.h"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <map>

using nlohmann::json;

namespace magshell {

namespace {

// A number the agent sent as a number or as text (lsblk, LVM and zfs send
// text); nullopt for "-", "none", "" and the like.
std::optional<std::uint64_t> number(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return std::nullopt;
    if (it->is_number_unsigned()) return it->get<std::uint64_t>();
    if (it->is_number_integer()) {
        const auto v = it->get<long long>();
        return v < 0 ? std::nullopt : std::optional<std::uint64_t>(static_cast<std::uint64_t>(v));
    }
    if (it->is_number_float()) {
        const double v = it->get<double>();
        return v < 0 ? std::nullopt : std::optional<std::uint64_t>(static_cast<std::uint64_t>(v));
    }
    if (!it->is_string()) return std::nullopt;
    const std::string s = it->get<std::string>();
    if (s.empty() || s.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
    try {
        return std::stoull(s);
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<double> decimal(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return std::nullopt;
    if (it->is_number()) return it->get<double>();
    if (!it->is_string()) return std::nullopt;
    std::string s = it->get<std::string>();
    if (!s.empty() && (s.back() == 'x' || s.back() == '%')) s.pop_back();
    if (s.empty()) return std::nullopt;
    try {
        std::size_t used = 0;
        const double v = std::stod(s, &used);
        return used == s.size() ? std::optional<double>(v) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::string text(const json& j, const char* key) {
    const auto it = j.find(key);
    if (it == j.end() || it->is_null()) return "";
    if (it->is_string()) return it->get<std::string>();
    if (it->is_boolean()) return it->get<bool>() ? "1" : "0";
    return it->dump();
}

void addDetail(StorageNode& n, const std::string& d) {
    if (d.empty()) return;
    if (!n.detail.empty()) n.detail += "; ";
    n.detail += d;
}

void raise(StorageNode& n, StorageSeverity s) {
    if (s > n.severity) n.severity = s;
}

std::string percent(double v) {
    char buf[32];
    std::snprintf(buf, sizeof buf, v < 10 && v != std::floor(v) ? "%.1f%%" : "%.0f%%", v);
    return buf;
}

// A mounted filesystem, with every place it is mounted.
struct Filesystem {
    const json* primary = nullptr;  // the mount of its root, else the first
    std::vector<std::string> targets;
    bool used = false;              // shown under a pool, volume or disk
};

class Builder {
public:
    explicit Builder(const json& r) : r_(r) {}

    StorageReport build() {
        indexMounts();
        indexLvm();
        if (const auto ls = r_.find("lsblk"); ls != r_.end() && ls->is_array()) indexLsblk(*ls);
        StorageReport report;
        if (auto s = zfs(); !s.empty())
            for (auto& n : s) report.sections.push_back(std::move(n));
        for (auto& n : lvm()) report.sections.push_back(std::move(n));
        if (auto d = disks(); !d.children.empty()) report.sections.push_back(std::move(d));
        if (auto o = others(); !o.children.empty()) report.sections.push_back(std::move(o));
        const json errors = r_.value("errors", json::object());
        for (const auto& [part, err] : errors.items()) {
            const std::string e = err.is_string() ? err.get<std::string>() : err.dump();
            if (e == "not installed") continue;
            std::string what = part == "lvm" ? "LVM" : part == "geom" ? "GEOM" : part;
            std::string note = what + ": " + e;
            if (part == "lvm" && (e.find("ermission") != std::string::npos || e.find("root") != std::string::npos))
                note += " (LVM details need a superuser connection)";
            report.notes.push_back(note);
        }
        return report;
    }

private:
    void indexMounts() {
        const auto it = r_.find("mounts");
        if (it == r_.end() || !it->is_array()) return;
        mounts_ = *it;
        for (const auto& m : mounts_) {
            // One filesystem per device: its kernel name, else its source.
            std::string key = text(m, "kname");
            if (key.empty()) key = text(m, "dev").empty() || text(m, "dev").rfind("0:", 0) == 0
                                       ? "src:" + text(m, "source") + "|" + text(m, "dev")
                                       : "dev:" + text(m, "dev");
            Filesystem& fs = filesystems_[key];
            fs.targets.push_back(text(m, "target"));
            if (!fs.primary || (text(*fs.primary, "root") != "/" && text(m, "root") == "/")) fs.primary = &m;
            if (const std::string d = text(m, "dev"); !d.empty() && d.rfind("0:", 0) != 0) byDev_[d] = key;
            if (const std::string k = text(m, "kname"); !k.empty()) byKname_[k] = key;
            if (text(m, "fstype") == "zfs") byDataset_[text(m, "source")] = key;
        }
    }

    Filesystem* findFs(const std::string& kname, const std::string& dev) {
        std::string key;
        if (const auto k = byKname_.find(kname); !kname.empty() && k != byKname_.end()) key = k->second;
        else if (const auto d = byDev_.find(dev); !dev.empty() && d != byDev_.end()) key = d->second;
        if (key.empty()) return nullptr;
        return &filesystems_[key];
    }

    // Puts a filesystem's usage and mount points on a node.
    void applyFs(StorageNode& n, Filesystem& fs, bool replaceSize = true) {
        fs.used = true;
        const json& m = *fs.primary;
        n.mount = text(m, "target");
        if (fs.targets.size() > 1) {
            std::string also;
            for (const auto& t : fs.targets)
                if (t != n.mount) also += (also.empty() ? "" : ", ") + t;
            addDetail(n, "also mounted at " + also);
        }
        if (m.contains("error")) {
            addDetail(n, "filesystem " + text(m, "error"));
            raise(n, StorageSeverity::Warn);
            return;
        }
        if (replaceSize || !n.size) n.size = number(m, "size");
        n.used = number(m, "used");
        n.avail = number(m, "avail");
        if (const std::string o = text(m, "options"); o == "ro" || o.rfind("ro,", 0) == 0) addDetail(n, "read-only");
        const auto files = number(m, "files"), filesFree = number(m, "files_free");
        if (files && filesFree && *files > 0) {
            const double inodes = 100.0 * static_cast<double>(*files - std::min(*files, *filesFree)) / *files;
            if (inodes >= 90) {
                addDetail(n, "inodes " + percent(inodes) + " used");
                raise(n, inodes >= 95 ? StorageSeverity::Fail : StorageSeverity::Warn);
            }
        }
        rateUsage(n);
    }

    static void rateUsage(StorageNode& n) {
        if (const auto u = n.usage()) {
            if (*u >= 0.95) raise(n, StorageSeverity::Fail);
            else if (*u >= 0.85) raise(n, StorageSeverity::Warn);
        }
    }

    // ---------------------------------------------------------------- ZFS

    StorageNode vdev(const json& v) {
        StorageNode n;
        n.name = text(v, "name");
        const std::string state = text(v, "state");
        const bool group = v.contains("children") && v["children"].is_array() && !v["children"].empty();
        const bool section = state.empty();  // logs, cache, spares, special, dedup
        n.type = section ? "vdev class" : group ? "vdev" : "device";
        if (!section) addDetail(n, state);
        if (!state.empty() && state != "ONLINE" && state != "AVAIL" && state != "INUSE")
            raise(n, state == "DEGRADED" ? StorageSeverity::Warn : StorageSeverity::Fail);
        std::string errs;
        for (const char* k : {"read", "write", "cksum"})
            if (const std::string e = text(v, k); !e.empty() && e != "0")
                errs += std::string(errs.empty() ? "" : ", ") + e + " " + k + " errors";
        if (!errs.empty()) {
            addDetail(n, errs);
            raise(n, StorageSeverity::Warn);
        }
        addDetail(n, text(v, "note"));
        if (!group) {
            std::string dev = text(v, "dev");
            if (dev.empty()) dev = n.name;
            zfsMembers_[dev] = currentPool_;
            zfsMembers_[n.name] = currentPool_;
        }
        if (v.contains("children") && v["children"].is_array())
            for (const auto& c : v["children"]) n.children.push_back(vdev(c));
        for (const auto& c : n.children) raise(n, c.severity);
        return n;
    }

    std::vector<StorageNode> zfs() {
        std::vector<StorageNode> out;
        const auto pools = r_.find("zpools");
        if (pools == r_.end() || !pools->is_array()) return out;
        // Datasets, by name; children follow their parent in zfs list's order.
        std::map<std::string, const json*> datasets;
        if (const auto d = r_.find("datasets"); d != r_.end() && d->is_array())
            for (const auto& ds : *d) datasets[text(ds, "name")] = &ds;

        for (const auto& p : *pools) {
            StorageNode pool;
            pool.name = currentPool_ = text(p, "name");
            pool.type = "ZFS pool";
            pool.size = number(p, "size");
            pool.used = number(p, "alloc");
            pool.avail = number(p, "free");
            const std::string health = text(p, "health");
            addDetail(pool, health);
            if (health != "ONLINE") raise(pool, health == "DEGRADED" ? StorageSeverity::Warn : StorageSeverity::Fail);
            if (const auto frag = decimal(p, "frag")) addDetail(pool, "fragmentation " + percent(*frag));
            const json st = p.value("status", json::object());
            if (const std::string s = text(st, "status"); !s.empty()) addDetail(pool, s);
            if (const std::string s = text(st, "scan"); !s.empty()) addDetail(pool, "scan: " + s);
            if (const std::string e = text(st, "errors"); !e.empty() && e != "No known data errors") {
                addDetail(pool, "errors: " + e);
                raise(pool, StorageSeverity::Fail);
            }
            rateUsage(pool);

            // The datasets, nested by name under the pool's root dataset.
            std::map<std::string, StorageNode> nodes;
            std::vector<std::string> order;
            for (const auto& [name, ds] : datasets) {
                if (name != pool.name && name.rfind(pool.name + "/", 0) != 0) continue;
                nodes[name] = dataset(*ds);
                order.push_back(name);
            }
            // Deepest first, so each one is complete when it moves to its parent.
            std::sort(order.begin(), order.end(), [](const std::string& a, const std::string& b) {
                const auto da = std::count(a.begin(), a.end(), '/'), db = std::count(b.begin(), b.end(), '/');
                return da != db ? da > db : a > b;
            });
            for (const auto& name : order) {
                const auto slash = name.rfind('/');
                if (slash == std::string::npos) continue;
                const auto parent = nodes.find(name.substr(0, slash));
                if (parent == nodes.end()) continue;
                StorageNode child = std::move(nodes[name]);
                nodes.erase(name);
                raise(parent->second, child.severity);
                parent->second.children.insert(parent->second.children.begin(), std::move(child));
            }
            for (auto& [name, n] : nodes) {
                raise(pool, n.severity);
                pool.children.push_back(std::move(n));
            }

            if (const auto cfg = st.find("config"); cfg != st.end() && cfg->is_array()) {
                StorageNode devices;
                devices.name = "devices";
                devices.type = "vdevs";
                for (const auto& v : *cfg) {
                    // The pool's own line holds the top-level vdevs; logs, cache, ... come after it.
                    if (text(v, "name") == pool.name && v.contains("children"))
                        for (const auto& c : v["children"]) devices.children.push_back(vdev(c));
                    else
                        devices.children.push_back(vdev(v));
                }
                for (const auto& c : devices.children) raise(devices, c.severity);
                raise(pool, devices.severity);
                pool.children.push_back(std::move(devices));
            }
            out.push_back(std::move(pool));
        }
        return out;
    }

    StorageNode dataset(const json& ds) {
        StorageNode n;
        const std::string name = text(ds, "name");
        const auto slash = name.rfind('/');
        n.name = slash == std::string::npos ? name : name.substr(slash + 1);
        const bool volume = text(ds, "type") == "volume";
        n.type = volume ? "zvol" : "dataset";
        n.used = number(ds, "used");
        n.avail = number(ds, "avail");
        if (volume) {
            n.size = number(ds, "volsize");
        } else if (n.used && n.avail) {
            n.size = *n.used + *n.avail;
        }
        if (const auto refer = number(ds, "refer")) addDetail(n, "refers to " + formatBytes(*refer));
        for (const auto& [key, label] : {std::pair{"quota", "quota"}, {"refquota", "refquota"},
                                         {"reservation", "reservation"}})
            if (const auto q = number(ds, key); q && *q > 0) addDetail(n, std::string(label) + " " + formatBytes(*q));
        if (const auto c = decimal(ds, "compressratio"); c && *c > 1.005) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "compression %.2fx", *c);
            addDetail(n, buf);
        }
        const std::string mp = text(ds, "mountpoint");
        if (const auto fs = byDataset_.find(name); fs != byDataset_.end()) {
            Filesystem& f = filesystems_[fs->second];
            f.used = true;
            n.mount = text(*f.primary, "target");
        } else if (text(ds, "mounted") == "yes" && !mp.empty() && mp[0] == '/') {
            n.mount = mp;
        } else if (!volume && mp != "none" && mp != "-" && !mp.empty() && mp != "legacy") {
            addDetail(n, "not mounted (" + mp + ")");
        }
        if (volume) {
            n.avail.reset();  // a zvol's "avail" is its pool's
            n.used.reset();
            if (const auto used = number(ds, "used")) addDetail(n, "uses " + formatBytes(*used) + " of the pool");
        }
        rateUsage(n);
        return n;
    }

    // ---------------------------------------------------------------- LVM

    void indexLvm() {
        if (const auto pvs = r_.find("pvs"); pvs != r_.end() && pvs->is_array())
            for (const auto& pv : *pvs) {
                std::string name = text(pv, "pv_name");
                if (name.rfind("/dev/", 0) == 0) name.erase(0, 5);
                pvOf_[name] = text(pv, "vg_name");
                if (const auto slash = name.rfind('/'); slash != std::string::npos)
                    pvOf_[name.substr(slash + 1)] = text(pv, "vg_name");
            }
    }

    std::vector<StorageNode> lvm() {
        std::vector<StorageNode> out;
        const auto vgs = r_.find("vgs");
        if (vgs == r_.end() || !vgs->is_array()) return out;
        for (const auto& vg : *vgs) {
            StorageNode n;
            n.name = text(vg, "vg_name");
            n.type = "LVM volume group";
            n.allocation = true;
            n.size = number(vg, "vg_size");
            n.avail = number(vg, "vg_free");
            if (n.size && n.avail) n.used = *n.size - std::min(*n.size, *n.avail);
            addDetail(n, text(vg, "pv_count") + " PV, " + text(vg, "lv_count") + " LV; free is unallocated space");
            const std::string vgAttr = text(vg, "vg_attr");
            if (vgAttr.size() >= 4 && vgAttr[3] == 'p') {
                addDetail(n, "PARTIAL: a physical volume is missing");
                raise(n, StorageSeverity::Fail);
            }

            if (const auto lvs = r_.find("lvs"); lvs != r_.end() && lvs->is_array())
                for (const auto& lv : *lvs) {
                    if (text(lv, "vg_name") != n.name) continue;
                    const std::string attr = text(lv, "lv_attr");
                    // Hidden internals ([pool_tdata], ...) aren't listed by lvs without -a.
                    StorageNode l;
                    l.name = text(lv, "lv_name");
                    const std::string seg = text(lv, "segtype");
                    l.type = seg.empty() ? "LV" : "LV (" + seg + ")";
                    l.size = number(lv, "lv_size");
                    if (const std::string origin = text(lv, "origin"); !origin.empty())
                        addDetail(l, "snapshot of " + origin);
                    if (const std::string pool = text(lv, "pool_lv"); !pool.empty() && seg != "thin-pool")
                        addDetail(l, "in thin pool " + pool);
                    if (seg == "thin-pool") {
                        if (const auto d = decimal(lv, "data_percent"); d && l.size) {
                            l.used = static_cast<std::uint64_t>(static_cast<double>(*l.size) * *d / 100.0);
                            l.avail = *l.size - std::min(*l.size, *l.used);
                        }
                        if (const auto m = decimal(lv, "metadata_percent")) {
                            addDetail(l, "metadata " + percent(*m) + " used");
                            if (*m >= 80) raise(l, *m >= 90 ? StorageSeverity::Fail : StorageSeverity::Warn);
                        }
                        rateUsage(l);
                    } else if (seg == "thin" || !text(lv, "origin").empty()) {
                        if (const auto d = decimal(lv, "data_percent")) addDetail(l, percent(*d) + " allocated");
                    }
                    const std::string dev = text(lv, "lv_kernel_major") + ":" + text(lv, "lv_kernel_minor");
                    if (Filesystem* fs = findFs("", dev)) {
                        l.type += " · " + text(*fs->primary, "fstype");
                        applyFs(l, *fs, false);
                    } else if (const auto k = lsblkByDev_.find(dev); k != lsblkByDev_.end()) {
                        if (const std::string fst = text(*k->second, "fstype"); !fst.empty()) l.type += " · " + fst;
                    }
                    if (attr.size() >= 5 && attr[4] != 'a' && attr[4] != '-' && seg != "thin-pool")
                        addDetail(l, "not active");
                    raise(n, l.severity);
                    n.children.push_back(std::move(l));
                }

            if (const auto pvs = r_.find("pvs"); pvs != r_.end() && pvs->is_array()) {
                StorageNode group;
                group.name = "physical volumes";
                group.type = "PVs";
                for (const auto& pv : *pvs) {
                    if (text(pv, "vg_name") != n.name) continue;
                    StorageNode p;
                    p.name = text(pv, "pv_name");
                    p.type = "PV";
                    p.size = number(pv, "pv_size");
                    p.avail = number(pv, "pv_free");
                    if (p.size && p.avail) p.used = *p.size - std::min(*p.size, *p.avail);
                    if (p.name == "[unknown]") {
                        addDetail(p, "missing");
                        raise(p, StorageSeverity::Fail);
                    }
                    raise(group, p.severity);
                    group.children.push_back(std::move(p));
                }
                if (!group.children.empty()) n.children.push_back(std::move(group));
            }
            // An almost fully allocated VG is normal: only its volumes count.
            for (const auto& c : n.children) raise(n, c.severity);
            out.push_back(std::move(n));
        }
        return out;
    }

    // ---------------------------------------------------------------- disks

    void indexLsblk(const json& devices) {
        for (const auto& d : devices) {
            if (const std::string mm = text(d, "maj:min"); !mm.empty()) lsblkByDev_[mm] = &d;
            if (d.contains("children") && d["children"].is_array()) indexLsblk(d["children"]);
        }
    }

    // What else uses a device, from its filesystem signature.
    void describeMember(StorageNode& n, const std::string& fstype, const std::string& label, const std::string& kname,
                        const std::string& name) {
        if (fstype == "zfs_member") {
            addDetail(n, "ZFS pool " + (label.empty() ? std::string("member") : label));
        } else if (fstype == "LVM2_member") {
            std::string vg;
            for (const auto& k : {kname, name, "mapper/" + name})
                if (const auto it = pvOf_.find(k); it != pvOf_.end()) vg = it->second;
            addDetail(n, vg.empty() ? "LVM physical volume" : "LVM volume group " + vg);
        } else if (fstype == "crypto_LUKS") {
            addDetail(n, "LUKS encrypted");
        } else if (fstype == "linux_raid_member") {
            addDetail(n, "RAID member" + (label.empty() ? std::string() : " of " + label));
        } else if (fstype == "swap") {
            addDetail(n, "swap");
        } else if (const auto z = zfsMembers_.find(kname); z != zfsMembers_.end()) {
            addDetail(n, "ZFS pool " + z->second);
        } else if (const auto z2 = zfsMembers_.find(name); z2 != zfsMembers_.end()) {
            addDetail(n, "ZFS pool " + z2->second);
        }
    }

    StorageNode blockDevice(const json& d) {
        StorageNode n;
        n.name = text(d, "name");
        const std::string type = text(d, "type"), fstype = text(d, "fstype"), kname = text(d, "kname");
        n.type = type == "part" ? "partition" : type == "lvm" ? "LV" : type;
        if (!fstype.empty() && fstype != "LVM2_member" && fstype != "zfs_member" && fstype != "crypto_LUKS" &&
            fstype != "linux_raid_member")
            n.type += " · " + fstype;
        n.size = number(d, "size");
        if (type == "disk") {
            std::string model = text(d, "model");
            while (!model.empty() && model.back() == ' ') model.pop_back();
            addDetail(n, model);
            const std::string tran = text(d, "tran");
            const std::string rota = text(d, "rota");
            std::string kind = rota == "1" || rota == "true" ? "rotating" : rota.empty() ? "" : "solid state";
            if (!tran.empty()) kind += (kind.empty() ? "" : ", ") + tran;
            addDetail(n, kind);
        }
        describeMember(n, fstype, text(d, "label"), kname, n.name);
        if (Filesystem* fs = findFs(kname, text(d, "maj:min"))) applyFs(n, *fs, false);
        if (d.contains("children") && d["children"].is_array())
            for (const auto& c : d["children"]) {
                n.children.push_back(blockDevice(c));
                raise(n, n.children.back().severity);
            }
        return n;
    }

    StorageNode disks() {
        StorageNode section;
        section.name = "disks";
        section.type = "block devices";
        if (const auto ls = r_.find("lsblk"); ls != r_.end() && ls->is_array()) {
            for (const auto& d : *ls) {
                const std::string type = text(d, "type");
                if (type == "loop" || type == "ram" || text(d, "name").rfind("zram", 0) == 0) continue;
                section.children.push_back(blockDevice(d));
            }
        } else if (const auto geom = r_.find("geom"); geom != r_.end() && geom->is_array()) {
            // kern.geom.conftxt: each line one level below the last line one rank up.
            std::vector<StorageNode*> stack;
            for (const auto& g : *geom) {
                const auto depth = static_cast<std::size_t>(g.value("depth", 0));
                const std::string cls = text(g, "class");
                StorageNode n;
                n.name = text(g, "name");
                n.size = number(g, "size");
                std::string ty = text(g, "type");
                n.type = cls == "DISK" ? "disk" : cls == "PART" ? "partition" : cls == "LABEL" ? "label"
                         : cls == "ELI" ? "encrypted (GELI)" : cls == "MIRROR" ? "gmirror" : cls;
                if (!ty.empty()) n.type += " · " + ty;
                if (cls == "DISK") addDetail(n, text(g, "scheme"));
                describeMember(n, "", "", n.name, n.name);
                if (Filesystem* fs = findFs(n.name, "")) {
                    n.type += " · " + text(*fs->primary, "fstype");
                    applyFs(n, *fs, false);
                }
                if (depth == 0 || stack.empty()) {
                    if (cls != "DISK" && cls != "MD") continue;  // md: memory disks
                    section.children.push_back(std::move(n));
                    stack.assign(1, &section.children.back());
                    continue;
                }
                stack.resize(std::min(stack.size(), depth));
                StorageNode* parent = stack.back();
                parent->children.push_back(std::move(n));
                stack.push_back(&parent->children.back());
            }
            for (auto& d : section.children) propagate(d);
        }
        for (const auto& c : section.children) raise(section, c.severity);
        return section;
    }

    static void propagate(StorageNode& n) {
        for (auto& c : n.children) {
            propagate(c);
            raise(n, c.severity);
        }
    }

    // ---------------------------------------------------------------- the rest

    StorageNode others() {
        StorageNode section;
        section.name = "other filesystems";
        section.type = "not on a disk above";
        for (auto& [key, fs] : filesystems_) {
            if (fs.used || !fs.primary) continue;
            const json& m = *fs.primary;
            const std::string fstype = text(m, "fstype"), target = text(m, "target");
            if (fstype == "zfs") continue;  // under its pool
            // Container layers and per-service credentials: many, and not storage to watch.
            if ((fstype == "overlay" && (target.find("/docker/") != std::string::npos ||
                                         target.find("/containers/") != std::string::npos)) ||
                target.rfind("/run/credentials/", 0) == 0)
                continue;
            StorageNode n;
            n.name = text(m, "source");
            n.type = fstype;
            applyFs(n, fs);
            if (n.size && *n.size == 0) continue;
            section.children.push_back(std::move(n));
        }
        std::sort(section.children.begin(), section.children.end(),
                  [](const StorageNode& a, const StorageNode& b) { return a.mount < b.mount; });
        for (const auto& c : section.children) raise(section, c.severity);
        return section;
    }

    const json& r_;
    json mounts_ = json::array();
    std::map<std::string, Filesystem> filesystems_;
    std::map<std::string, std::string> byDev_, byKname_, byDataset_;
    std::map<std::string, std::string> pvOf_;         // device -> volume group
    std::map<std::string, std::string> zfsMembers_;   // device -> pool
    std::map<std::string, const json*> lsblkByDev_;   // maj:min -> lsblk entry
    std::string currentPool_;
};

}  // namespace

std::optional<double> StorageNode::usage() const {
    if (!used || !avail || *used + *avail == 0) return std::nullopt;
    return static_cast<double>(*used) / static_cast<double>(*used + *avail);
}

StorageReport buildStorageReport(const json& result) {
    Builder b(result);
    return b.build();
}

std::string formatBytes(std::uint64_t bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024 && u < 6) v /= 1024, ++u;
    char buf[32];
    if (u == 0) std::snprintf(buf, sizeof buf, "%llu B", static_cast<unsigned long long>(bytes));
    else std::snprintf(buf, sizeof buf, v < 10 ? "%.2f %s" : v < 100 ? "%.1f %s" : "%.0f %s", v, units[u]);
    return buf;
}

std::string usageBar(const StorageNode& n) {
    const auto u = n.usage();
    if (!u) return "";
    const int filled = std::clamp(static_cast<int>(std::lround(*u * 10)), 0, 10);
    std::string bar;
    for (int i = 0; i < 10; ++i) bar += i < filled ? "█" : "░";
    bar += " " + percent(*u * 100);
    if (*u >= 0.95 && !n.allocation) bar += " ⚠";
    return bar;
}

StorageSeverity worstSeverity(const StorageNode& n, std::size_t* count) {
    StorageSeverity worst = n.severity;
    // Counted where a problem starts: not the parents it is passed up to.
    bool own = n.severity != StorageSeverity::Ok;
    for (const auto& c : n.children) {
        if (c.severity >= n.severity) own = false;
        if (const StorageSeverity s = worstSeverity(c, count); s > worst) worst = s;
    }
    if (own && count) ++*count;
    return worst;
}

}  // namespace magshell
