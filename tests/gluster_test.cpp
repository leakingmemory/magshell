// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// GlusterFS: joining several hosts' reports into volumes, bricks, clients and peers.
#include <iostream>
#include <string>

#include "Gluster.h"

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

static const GlusterNode* find(const GlusterNode& n, const std::string& name) {
    if (n.name == name) return &n;
    for (const auto& c : n.children)
        if (const auto* f = find(c, name)) return f;
    return nullptr;
}

static bool contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }

// Kube1's report, as the agent gave it on the real host.
static json kube(const std::string& name, const std::string& addr, const std::string& via = "Storage3.esxi2",
                 const std::string& viaAddr = "10.55.1.104") {
    return {{"hostname", name}, {"fqdn", "localhost"}, {"addresses", {addr, "192.168.18.3"}}, {"errors", json::object()},
            {"mounts", {{{"source", via + ":/gv0"}, {"target", "/ceph"}, {"servers", {via}}, {"volume", "gv0"},
                         {"backup_servers", json::array()}, {"resolved", {{via, {viaAddr}}}},
                         {"size", 31526391808ull}, {"used", 3303219200ull}, {"avail", 26911047680ull}}}}};
}

// A Storage host's report without root (Storage.esxi2's, as the agent gave it).
static json storage(const std::string& name, const std::string& addr, bool brickRunning = true) {
    json bricks = json::array();
    if (brickRunning)
        bricks.push_back({{"pid", 1100}, {"kind", "brick"}, {"host", name}, {"path", "/data/brick1/gv0"},
                          {"volume", "gv0"}, {"port", "53473"}, {"size", 31526391808ull},
                          {"used", 2986016768ull}, {"avail", 26912985088ull}});
    return {{"hostname", name}, {"fqdn", name}, {"addresses", {addr}},
            {"errors", {{"gluster", "the gluster command needs a superuser connection"}}}, {"mounts", json::array()},
            {"server", {{"glusterd", true}, {"bricks", bricks},
                        {"layout", {{{"name", "gv0"}, {"bricks", {{{"host", "Storage.esxi2"}, {"path", "/data/brick1/gv0"}},
                                                                  {{"host", "Storage2.esxi2"}, {"path", "/data/brick1/gv0"}},
                                                                  {{"host", "Storage3.esxi2"}, {"path", "/data/brick1/gv0"}}}}}}},
                        {"resolved", {{"Storage.esxi2", {"10.55.1.101"}}, {"Storage2.esxi2", {"10.55.1.105"}},
                                      {"Storage3.esxi2", {"10.55.1.104"}}}}}}};
}

int main() {
    {
        // The 'gentoo' group, none as superuser; Storage2's brick isn't running.
        const GlusterReport r = buildGlusterReport({
            {"Kube1.esxi2", kube("Kube1", "10.55.1.112")},
            {"Kube2.esxi2", kube("Kube2", "10.55.1.113", "Storage.esxi2", "10.55.1.101")},
            {"Storage.esxi2", storage("Storage.esxi2", "10.55.1.101")},
            {"Storage2.esxi2", storage("Storage2.esxi2", "10.55.1.105", false)},
            {"Storage3.esxi2", storage("Storage3.esxi2", "10.55.1.104")},
            {"Desktop.esxi2", {{"hostname", "desktop"}, {"addresses", {"10.55.1.50"}}, {"mounts", json::array()}}},
        });
        CHECK(r.involved == 5);
        CHECK(r.sections.size() == 2);  // gv0, servers
        const GlusterNode& gv0 = r.sections[0];
        CHECK(gv0.name == "gv0" && gv0.kind == "volume" && contains(gv0.detail, "superuser connection shows type"));
        CHECK(gv0.size == 31526391808ull);  // as its clients see it
        const GlusterNode* bricks = find(gv0, "bricks");
        CHECK(bricks && bricks->children.size() == 3);
        const GlusterNode* b1 = find(*bricks, "Storage.esxi2:/data/brick1/gv0");
        CHECK(b1 && b1->host == "Storage.esxi2" && b1->state == "running" && contains(b1->detail, "port 53473"));
        CHECK(b1->used == 2986016768ull);
        const GlusterNode* b2 = find(*bricks, "Storage2.esxi2:/data/brick1/gv0");
        CHECK(b2 && b2->host == "Storage2.esxi2" && b2->state == "not running" && b2->severity == StorageSeverity::Fail);
        CHECK(gv0.severity == StorageSeverity::Fail);

        // Clients: each through the server it names, matched by address to the inventory host.
        const GlusterNode* clients = find(gv0, "clients");
        CHECK(clients && clients->children.size() == 2);
        const GlusterNode* k1 = find(*clients, "Kube1.esxi2");
        CHECK(k1 && k1->host == "Storage3.esxi2" && k1->state == "mounted");
        CHECK(contains(k1->detail, "at /ceph") && contains(k1->detail, "via Storage3.esxi2 = 10.55.1.104"));
        CHECK(find(*clients, "Kube2.esxi2")->host == "Storage.esxi2");

        const GlusterNode& servers = r.sections[1];
        CHECK(servers.name == "servers" && servers.children.size() == 3);
        CHECK(servers.children[0].state == "running" && contains(servers.children[0].detail, "peers need a superuser"));
        CHECK(r.notes.size() == 1 && contains(r.notes[0], "need a superuser connection to Storage.esxi2, Storage2.esxi2"));
    }

    {
        // Only the clients selected: the volume is named, its servers not read.
        const GlusterReport r = buildGlusterReport({{"Kube1.esxi2", kube("Kube1", "10.55.1.112")}});
        CHECK(r.sections.size() == 1 && r.sections[0].name == "gv0");
        CHECK(contains(r.sections[0].detail, "served by storage3.esxi2, which wasn't read"));
        CHECK(find(r.sections[0], "Kube1.esxi2")->host.empty());
    }

    {
        // As superuser on Storage: the CLI's view, with an offline brick, heal and a lost peer.
        json s = storage("Storage.esxi2", "10.55.1.101");
        s["errors"] = json::object();
        s["server"]["volumes"] = {{{"name", "gv0"}, {"type", "Replicate"}, {"status", "Started"},
                                   {"layout", "1 x 3 = 3"}, {"id", "5c7e"}, {"options", {{"nfs.disable", "on"}}},
                                   {"bricks", {{{"host", "Storage.esxi2"}, {"path", "/data/brick1/gv0"}, {"arbiter", false}},
                                               {{"host", "Storage2.esxi2"}, {"path", "/data/brick1/gv0"}, {"arbiter", false}},
                                               {{"host", "10.55.1.104"}, {"path", "/data/brick1/gv0"}, {"arbiter", true}}}}}};
        s["server"]["peers"] = {{{"hostname", "Storage2.esxi2"}, {"state", "Peer in Cluster (Connected)"},
                                 {"other_names", {"10.55.1.105"}}},
                                {{"hostname", "10.55.1.104"}, {"state", "Peer in Cluster (Disconnected)"},
                                 {"other_names", json::array()}}};
        s["server"]["status"] = {{{"name", "gv0"}, {"processes", {
            {{"kind", "brick"}, {"host", "Storage.esxi2"}, {"path", "/data/brick1/gv0"}, {"online", true}, {"port", "53473"}, {"pid", "1100"}},
            {{"kind", "brick"}, {"host", "Storage2.esxi2"}, {"path", "/data/brick1/gv0"}, {"online", false}, {"port", "N/A"}, {"pid", "N/A"}}}}}};
        s["server"]["heal"] = {{"gv0", {{{"host", "Storage.esxi2"}, {"path", "/data/brick1/gv0"}, {"status", "Connected"},
                                         {"pending", 11}, {"split_brain", 0}}}}};
        const GlusterReport r = buildGlusterReport({{"Storage.esxi2", s}, {"Kube1.esxi2", kube("Kube1", "10.55.1.112")},
                                                    {"Storage3.esxi2", storage("Storage3.esxi2", "10.55.1.104")}});
        CHECK(r.notes.size() == 1);  // Storage3 still not as superuser
        const GlusterNode& gv0 = r.sections[0];
        CHECK(gv0.kind == "Replicate 1 x 3 = 3" && gv0.state == "Started" && contains(gv0.detail, "1 options set"));
        const GlusterNode* b1 = find(gv0, "Storage.esxi2:/data/brick1/gv0");
        CHECK(b1->state == "online" && contains(b1->detail, "11 pending heal") && b1->severity == StorageSeverity::Warn);
        const GlusterNode* b2 = find(gv0, "Storage2.esxi2:/data/brick1/gv0");
        CHECK(b2->state == "offline" && b2->severity == StorageSeverity::Fail);
        // Named by address: still Storage3, by its own addresses; its process seen there.
        const GlusterNode* b3 = find(gv0, "10.55.1.104:/data/brick1/gv0");
        CHECK(b3 && b3->host == "Storage3.esxi2" && b3->kind == "arbiter brick" && b3->state == "running");
        // Kube1 mounts through Storage3, which serves this same volume.
        CHECK(find(gv0, "Kube1.esxi2") && r.sections.size() == 2);
        const GlusterNode* peer = find(r.sections[1], "10.55.1.104");
        CHECK(peer && peer->host == "Storage3.esxi2" && peer->severity == StorageSeverity::Fail);
        CHECK(find(r.sections[1], "Storage2.esxi2")->host.empty());  // not in this selection
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
