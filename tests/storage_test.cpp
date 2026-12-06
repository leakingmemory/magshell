// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Storage hierarchy: ZFS, LVM, disks and other filesystems from the agent's reply.
#include <iostream>
#include <string>

#include "Storage.h"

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

static const StorageNode* find(const StorageNode& n, const std::string& name) {
    if (n.name == name) return &n;
    for (const auto& c : n.children)
        if (const auto* f = find(c, name)) return f;
    return nullptr;
}

static const StorageNode* find(const StorageReport& r, const std::string& name) {
    for (const auto& s : r.sections)
        if (const auto* f = find(s, name)) return f;
    return nullptr;
}

static const StorageNode* section(const StorageReport& r, const std::string& name) {
    for (const auto& s : r.sections)
        if (s.name == name) return &s;
    return nullptr;
}

static const std::uint64_t G = 1024ull * 1024 * 1024;

static json mount(const std::string& source, const std::string& target, const std::string& fstype,
                  const std::string& dev, const std::string& kname, std::uint64_t size, std::uint64_t used,
                  std::uint64_t avail, const std::string& root = "/") {
    json m = {{"source", source}, {"target", target}, {"fstype", fstype}, {"options", "rw,relatime"},
              {"dev", dev},       {"root", root},     {"size", size},     {"used", used},
              {"avail", avail},   {"files", 1000000}, {"files_free", 900000}};
    if (!kname.empty()) m["kname"] = kname;
    return m;
}

static json linuxHost() {
    json r;
    r["system"] = "Linux";
    r["errors"] = json::object();
    r["mounts"] = {
        mount("/dev/mapper/vg0-root", "/", "ext4", "254:1", "dm-1", 50 * G, 48 * G, 1 * G),  // 98%: Fail
        mount("/dev/mapper/vg0-home", "/home", "xfs", "254:2", "dm-2", 200 * G, 100 * G, 100 * G),
        mount("/dev/mapper/vg0-home", "/srv/www", "xfs", "254:2", "dm-2", 200 * G, 100 * G, 100 * G, "/www"),
        mount("/dev/sda1", "/boot", "ext4", "8:1", "sda1", 1 * G, G / 4, 3 * G / 4),
        mount("tank/data", "/tank/data", "zfs", "0:50", "", 0, 0, 0),
        mount("nas:/export", "/mnt/nas", "nfs4", "0:60", "", 0, 0, 0),
        mount("tmpfs", "/tmp", "tmpfs", "0:30", "", 8 * G, G, 7 * G),
        mount("overlay", "/var/lib/docker/overlay2/abc/merged", "overlay", "0:70", "", 50 * G, 48 * G, 1 * G),
        mount("tmpfs", "/run/credentials/systemd-journald.service", "tmpfs", "0:37", "", 1 << 20, 0, 1 << 20),
    };
    r["mounts"][5].erase("size");
    r["mounts"][5]["error"] = "not responding";
    r["mounts"][1]["files_free"] = 20000;  // 98% inodes used
    r["mounts"][2]["files_free"] = 20000;

    r["lsblk"] = json::parse(R"([
      {"name":"sda","kname":"sda","maj:min":"8:0","type":"disk","size":"256060514304","fstype":null,
       "model":"Samsung SSD 860 ","rota":false,"tran":"sata","children":[
        {"name":"sda1","kname":"sda1","maj:min":"8:1","type":"part","size":1073741824,"fstype":"ext4"},
        {"name":"sda2","kname":"sda2","maj:min":"8:2","type":"part","size":254986772480,"fstype":"crypto_LUKS",
         "children":[
          {"name":"luks-sda2","kname":"dm-0","maj:min":"254:0","type":"crypt","size":254970000000,
           "fstype":"LVM2_member","children":[
            {"name":"vg0-root","kname":"dm-1","maj:min":"254:1","type":"lvm","size":53687091200,"fstype":"ext4"},
            {"name":"vg0-home","kname":"dm-2","maj:min":"254:2","type":"lvm","size":214748364800,"fstype":"xfs"},
            {"name":"vg0-swap","kname":"dm-3","maj:min":"254:3","type":"lvm","size":8589934592,"fstype":"swap"}
          ]}
        ]}
      ]},
      {"name":"sdb","kname":"sdb","maj:min":"8:16","type":"disk","size":4000787030016,"model":"WDC WD40EFRX",
       "rota":"1","tran":"sata","children":[
        {"name":"sdb1","kname":"sdb1","maj:min":"8:17","type":"part","size":4000000000000,"fstype":"zfs_member",
         "label":"tank"}]},
      {"name":"sdc","kname":"sdc","maj:min":"8:32","type":"disk","size":4000787030016,"rota":"1","children":[
        {"name":"sdc1","kname":"sdc1","maj:min":"8:33","type":"part","size":4000000000000,"fstype":"zfs_member",
         "label":"tank"}]},
      {"name":"loop0","kname":"loop0","maj:min":"7:0","type":"loop","size":4096,"fstype":"squashfs"}
    ])");

    r["zpools"] = json::parse(R"([{"name":"tank","size":"3985729650688","alloc":"1992864825344",
        "free":"1992864825344","frag":"12","cap":"50","health":"DEGRADED",
        "status":{"name":"tank","state":"DEGRADED","status":"One or more devices could not be opened.",
          "scan":"scrub repaired 0B","errors":"No known data errors","config":[
           {"name":"tank","state":"DEGRADED","read":"0","write":"0","cksum":"0","note":"","children":[
             {"name":"mirror-0","state":"DEGRADED","read":"0","write":"0","cksum":"0","note":"","children":[
               {"name":"disk/by-id/ata-WDC-part1","dev":"sdb1","state":"ONLINE","read":"0","write":"0",
                "cksum":"2","note":"","children":[]},
               {"name":"sdc1","dev":"sdc1","state":"UNAVAIL","read":"0","write":"0","cksum":"0",
                "note":"cannot open","children":[]}]}]},
           {"name":"logs","state":"","note":"","children":[
             {"name":"nvme0n1p4","state":"ONLINE","read":"0","write":"0","cksum":"0","note":"","children":[]}]}
          ]}}])");
    r["datasets"] = json::parse(R"([
      {"name":"tank","type":"filesystem","used":"1900000000000","avail":"1800000000000","refer":"98304",
       "quota":"0","refquota":"0","reservation":"0","volsize":"-","mountpoint":"/tank","mounted":"no",
       "compressratio":"1.00"},
      {"name":"tank/data","type":"filesystem","used":"1500000000000","avail":"100000000000",
       "refer":"1500000000000","quota":"1600000000000","refquota":"0","reservation":"0","volsize":"-",
       "mountpoint":"/tank/data","mounted":"yes","compressratio":"1.37"},
      {"name":"tank/data/old","type":"filesystem","used":"1000","avail":"100000000000","refer":"1000",
       "quota":"0","refquota":"0","reservation":"0","volsize":"-","mountpoint":"/tank/data/old",
       "mounted":"yes","compressratio":"1.00"},
      {"name":"tank/vm","type":"volume","used":"107374182400","avail":"1800000000000","refer":"50000000000",
       "quota":"-","refquota":"-","reservation":"-","volsize":"107374182400","mountpoint":"-","mounted":"-",
       "compressratio":"1.10"}
    ])");

    r["vgs"] = json::parse(R"([{"vg_name":"vg0","vg_size":"254970000000","vg_free":"1000000000",
        "pv_count":"1","lv_count":"4","vg_attr":"wz--n-"}])");
    r["lvs"] = json::parse(R"([
      {"lv_name":"root","vg_name":"vg0","lv_size":"53687091200","lv_attr":"-wi-ao----","pool_lv":"","origin":"",
       "data_percent":"","metadata_percent":"","lv_kernel_major":"254","lv_kernel_minor":"1","segtype":"linear"},
      {"lv_name":"home","vg_name":"vg0","lv_size":"214748364800","lv_attr":"-wi-ao----","pool_lv":"","origin":"",
       "data_percent":"","metadata_percent":"","lv_kernel_major":"254","lv_kernel_minor":"2","segtype":"linear"},
      {"lv_name":"swap","vg_name":"vg0","lv_size":"8589934592","lv_attr":"-wi-ao----","pool_lv":"","origin":"",
       "data_percent":"","metadata_percent":"","lv_kernel_major":"254","lv_kernel_minor":"3","segtype":"linear"},
      {"lv_name":"thin","vg_name":"vg0","lv_size":"10737418240","lv_attr":"twi-a-tz--","pool_lv":"","origin":"",
       "data_percent":"50.00","metadata_percent":"91.20","lv_kernel_major":"254","lv_kernel_minor":"5",
       "segtype":"thin-pool"}
    ])");
    r["pvs"] = json::parse(R"([{"pv_name":"/dev/mapper/luks-sda2","vg_name":"vg0","pv_size":"254970000000",
        "pv_free":"1000000000","dev_size":"254970000000"}])");
    return r;
}

static json freebsdHost() {
    json r;
    r["system"] = "FreeBSD";
    r["errors"] = {{"lvm", "not installed"}};
    r["mounts"] = {mount("zroot/ROOT/default", "/", "zfs", "", "", 100 * G, 20 * G, 80 * G),
                   mount("/dev/ada1p1", "/data", "ufs", "", "ada1p1", 500 * G, 100 * G, 400 * G)};
    r["geom"] = json::parse(R"([
      {"depth":0,"class":"DISK","name":"ada0","size":240057409536,"sector":512,"type":"","scheme":""},
      {"depth":1,"class":"PART","name":"ada0p1","size":524288,"sector":512,"type":"freebsd-boot","scheme":"GPT"},
      {"depth":1,"class":"PART","name":"ada0p2","size":238000000000,"sector":512,"type":"freebsd-zfs","scheme":"GPT"},
      {"depth":2,"class":"LABEL","name":"gpt/zfs0","size":238000000000,"sector":512,"type":"","scheme":""},
      {"depth":0,"class":"DISK","name":"ada1","size":500107862016,"sector":512,"type":"","scheme":""},
      {"depth":1,"class":"PART","name":"ada1p1","size":500000000000,"sector":512,"type":"freebsd-ufs","scheme":"GPT"}
    ])");
    r["zpools"] = json::parse(R"([{"name":"zroot","size":"238000000000","alloc":"40000000000",
        "free":"198000000000","frag":"3","cap":"16","health":"ONLINE","status":{"config":[
          {"name":"zroot","state":"ONLINE","read":"0","write":"0","cksum":"0","note":"","children":[
            {"name":"gpt/zfs0","dev":"gpt/zfs0","state":"ONLINE","read":"0","write":"0","cksum":"0","note":"",
             "children":[]}]}]}}])");
    r["datasets"] = json::parse(R"([
      {"name":"zroot","type":"filesystem","used":"40000000000","avail":"190000000000","refer":"96K",
       "quota":"none","refquota":"none","reservation":"none","volsize":"-","mountpoint":"none","mounted":"no",
       "compressratio":"1.50"},
      {"name":"zroot/ROOT","type":"filesystem","used":"30000000000","avail":"190000000000","refer":"96",
       "quota":"0","refquota":"0","reservation":"0","volsize":"-","mountpoint":"none","mounted":"no",
       "compressratio":"1.62"},
      {"name":"zroot/ROOT/default","type":"filesystem","used":"30000000000","avail":"190000000000",
       "refer":"30000000000","quota":"0","refquota":"0","reservation":"0","volsize":"-","mountpoint":"/",
       "mounted":"yes","compressratio":"1.62"}
    ])");
    return r;
}

int main() {
    CHECK(formatBytes(512) == "512 B");
    CHECK(formatBytes(1536) == "1.50 KiB");
    CHECK(formatBytes(50 * G) == "50.0 GiB");
    CHECK(formatBytes(4000787030016ull) == "3.64 TiB");

    {
        const StorageReport r = buildStorageReport(linuxHost());
        CHECK(r.notes.empty());
        // Sections: the pool, the volume group, disks, other filesystems.
        CHECK(r.sections.size() == 4);
        CHECK(r.sections[0].name == "tank" && r.sections[0].type == "ZFS pool");
        CHECK(r.sections[1].name == "vg0" && r.sections[1].type == "LVM volume group");
        CHECK(r.sections[2].name == "disks" && r.sections[3].name == "other filesystems");

        // ZFS: health, datasets nested by name, devices with their states.
        const StorageNode& tank = r.sections[0];
        CHECK(tank.severity == StorageSeverity::Fail);  // degraded, from the device that can't be opened
        CHECK(tank.detail.find("DEGRADED") != std::string::npos);
        CHECK(tank.detail.find("fragmentation 12%") != std::string::npos);
        CHECK(tank.usage() && *tank.usage() > 0.49 && *tank.usage() < 0.51);
        const StorageNode* root = &tank.children.at(0);  // the pool's root dataset
        CHECK(root->name == "tank" && root->type == "dataset");
        const StorageNode* data = find(tank, "data");
        CHECK(data && data->mount == "/tank/data" && data->children.size() == 1 && data->children[0].name == "old");
        CHECK(data->detail.find("quota 1.46 TiB") != std::string::npos);
        CHECK(data->detail.find("compression 1.37x") != std::string::npos);
        CHECK(data->severity == StorageSeverity::Warn);  // 1.5T used of 1.6T
        CHECK(root->detail.find("not mounted (/tank)") != std::string::npos);
        const StorageNode* vm = find(tank, "vm");
        CHECK(vm && vm->type == "zvol" && vm->size == 107374182400ull && !vm->usage());
        const StorageNode* devices = find(tank, "devices");
        CHECK(devices && devices->children.size() == 2);
        const StorageNode* sdc1 = find(*devices, "sdc1");
        CHECK(sdc1 && sdc1->severity == StorageSeverity::Fail && sdc1->detail.find("cannot open") != std::string::npos);
        const StorageNode* sdb1 = find(*devices, "disk/by-id/ata-WDC-part1");
        CHECK(sdb1 && sdb1->detail.find("2 cksum errors") != std::string::npos);
        CHECK(find(*devices, "logs") && find(*devices, "logs")->type == "vdev class");

        // LVM: volumes with their filesystems, thin pool usage, PVs.
        const StorageNode& vg = r.sections[1];
        const StorageNode* lvRoot = find(vg, "root");
        CHECK(lvRoot && lvRoot->mount == "/" && lvRoot->type == "LV (linear) · ext4");
        CHECK(lvRoot->severity == StorageSeverity::Fail && usageBar(*lvRoot).find("⚠") != std::string::npos);
        const StorageNode* home = find(vg, "home");
        CHECK(home && home->mount == "/home" && home->detail.find("also mounted at /srv/www") != std::string::npos);
        CHECK(home->detail.find("inodes 98% used") != std::string::npos);
        CHECK(home->size == 214748364800ull);  // the LV's size, not the filesystem's
        const StorageNode* swap = find(vg, "swap");
        CHECK(swap && swap->type == "LV (linear) · swap" && swap->mount.empty());
        const StorageNode* thin = find(vg, "thin");
        CHECK(thin && thin->usage() && *thin->usage() > 0.49 && thin->severity == StorageSeverity::Fail);
        CHECK(thin->detail.find("metadata 91% used") != std::string::npos);
        CHECK(vg.severity == StorageSeverity::Fail);  // from root and thin; 99.6% allocated alone is fine
        CHECK(usageBar(vg).find("\u26a0") == std::string::npos);
        CHECK(usageBar(tank).find("\u26a0") == std::string::npos);   // 50%: its trouble is a device
        CHECK(usageBar(*home).find("\u26a0") == std::string::npos);  // 50%: its trouble is inodes
        const StorageNode* pv = find(vg, "/dev/mapper/luks-sda2");
        CHECK(pv && pv->type == "PV");

        // Disks: the chain from disk to logical volume; members say what they belong to.
        const StorageNode* disks = section(r, "disks");
        CHECK(disks && disks->children.size() == 3);  // no loop device
        const StorageNode* sda = find(*disks, "sda");
        CHECK(sda && sda->detail == "Samsung SSD 860; solid state, sata");
        const StorageNode* boot = find(*disks, "sda1");
        CHECK(boot && boot->mount == "/boot" && boot->type == "partition · ext4");
        CHECK(find(*disks, "sda2")->detail == "LUKS encrypted");
        CHECK(find(*disks, "luks-sda2")->detail == "LVM volume group vg0");
        CHECK(find(*disks, "vg0-root") && find(*disks, "vg0-root")->mount == "/");
        CHECK(find(*disks, "sdb1")->detail == "ZFS pool tank");
        CHECK(find(*disks, "sdb")->detail == "WDC WD40EFRX; rotating, sata");

        // The rest: NFS (not responding), tmpfs; no zfs, container layers or credentials.
        const StorageNode* other = section(r, "other filesystems");
        CHECK(other && other->children.size() == 2);
        CHECK(other->children[0].mount == "/mnt/nas" && other->children[0].severity == StorageSeverity::Warn);
        CHECK(other->children[0].detail == "filesystem not responding");
        CHECK(other->children[1].mount == "/tmp" && other->children[1].type == "tmpfs");

        std::size_t problems = 0;
        CHECK(worstSeverity(r.sections[1], &problems) == StorageSeverity::Fail);
        CHECK(problems == 3);  // root, home (inodes), thin
    }

    {
        const StorageReport r = buildStorageReport(freebsdHost());
        CHECK(r.notes.empty());  // "not installed" isn't worth a note
        CHECK(r.sections.size() == 2);  // zroot, disks: /data is on ada1p1
        const StorageNode* def = find(r, "default");
        CHECK(def && def->mount == "/" && find(r.sections[0], "ROOT")->children.size() == 1);
        const StorageNode* disks = section(r, "disks");
        CHECK(disks && disks->children.size() == 2);
        const StorageNode* label = find(*disks, "gpt/zfs0");
        CHECK(label && label->type == "label" && label->detail == "ZFS pool zroot");
        CHECK(find(*disks, "ada0p2")->type == "partition · freebsd-zfs");
        const StorageNode* data = find(*disks, "ada1p1");
        CHECK(data && data->mount == "/data" && data->type == "partition · freebsd-ufs · ufs");
        CHECK(data->usage() && *data->usage() == 0.2);
    }

    {
        json r = linuxHost();
        r.erase("vgs");
        r.erase("lvs");
        r.erase("pvs");
        r["errors"]["lvm"] = "/run/lock/lvm/P_global:aux: open failed: Permission denied";
        const StorageReport rep = buildStorageReport(r);
        CHECK(rep.notes.size() == 1 && rep.notes[0].find("need a superuser connection") != std::string::npos);
        CHECK(find(rep, "vg0-root") && find(rep, "vg0-root")->mount == "/");  // still under its disk
        CHECK(find(rep, "luks-sda2")->detail == "LVM physical volume");
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
