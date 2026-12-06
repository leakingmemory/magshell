// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Adding groups and hosts to INI inventories without disturbing the rest.
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>

#include "InventoryEditor.h"

using namespace magshell;
namespace fs = std::filesystem;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

#define CHECK_EQ(a, b)                                                                          \
    do {                                                                                        \
        const auto& a_ = (a);                                                                   \
        const auto& b_ = (b);                                                                   \
        if (!(a_ == b_)) {                                                                      \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #a " == " #b "\n--- got:\n" \
                      << a_ << "\n--- expected:\n" << b_ << "\n";                               \
            ++failures;                                                                         \
        }                                                                                       \
    } while (0)

static std::string readFile(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::stringstream b;
    b << in.rdbuf();
    return b.str();
}

static void writeFile(const fs::path& p, const std::string& text) {
    std::ofstream(p, std::ios::binary) << text;
}

static const char* kBase =
    "# production\n"
    "bastion.example.com\n"
    "\n"
    "[web]\n"
    "web1 ansible_host=10.0.0.1\n"
    "web2\n"
    "\n"
    "# databases below\n"
    "[db]\n"
    "db1\n"
    "\n"
    "[prod:children]\n"
    "web\n"
    "\n"
    "[web:vars]\n"
    "http_port=80\n";

int main(int, char** argv0) {
    const fs::path dir = fs::absolute(argv0[0]).parent_path() / "inventory-editor-test";
    fs::remove_all(dir);
    fs::create_directories(dir);

    // A host goes after the group's last entry; comments leading into the next section stay put.
    {
        InventoryEditor e;
        e.loadText(dir / "a", kBase);
        CHECK(e.addHost("web3", "web", {{"ansible_user", "deploy"}}).empty());
        CHECK(e.addHost("db2", "db", {}).empty());
        CHECK(e.modified());
        const Inventory inv = e.inventory();
        CHECK(inv.group("web")->hosts.size() == 3 && inv.group("db")->hosts.size() == 2);
        CHECK(inv.effectiveVars("web3").at("ansible_user") == "deploy");
        CHECK(inv.effectiveVars("web3").at("http_port") == "80");
        CHECK(e.save().empty());
        CHECK_EQ(readFile(dir / "a"), std::string("# production\n"
                                                 "bastion.example.com\n"
                                                 "\n"
                                                 "[web]\n"
                                                 "web1 ansible_host=10.0.0.1\n"
                                                 "web2\n"
                                                 "web3 ansible_user=deploy\n"
                                                 "\n"
                                                 "# databases below\n"
                                                 "[db]\n"
                                                 "db1\n"
                                                 "db2\n"
                                                 "\n"
                                                 "[prod:children]\n"
                                                 "web\n"
                                                 "\n"
                                                 "[web:vars]\n"
                                                 "http_port=80\n"));
        CHECK(!e.modified());
    }
    // Groups: top level, as a child of a group with a children section, and of one without
    {
        InventoryEditor e;
        e.loadText(dir / "b", kBase);
        CHECK(e.addGroup("cache", "").empty());
        CHECK(e.addGroup("api", "prod").empty());
        CHECK(e.addGroup("replicas", "db").empty());
        CHECK(e.addHost("redis1", "cache", {}).empty());
        CHECK(e.addHost("api1", "api", {}).empty());
        const Inventory inv = e.inventory();
        CHECK(inv.group("prod")->children == (std::vector<std::string>{"web", "api"}));
        CHECK(inv.group("db")->children == (std::vector<std::string>{"replicas"}));
        CHECK(inv.group("cache")->hosts == (std::vector<std::string>{"redis1"}));
        CHECK(e.save().empty());
        CHECK_EQ(readFile(dir / "b"), std::string(kBase).replace(std::string(kBase).find("web\n\n[web:vars]"), 4, "web\napi\n") +
                                          "\n[cache]\nredis1\n\n[db:children]\nreplicas\n\n[api]\napi1\n");
    }
    // Ungrouped hosts join the ones above the first header; a host-less file gets [ungrouped]
    {
        InventoryEditor e;
        e.loadText(dir / "c", kBase);
        CHECK(e.addHost("jump2", "", {}).empty());
        CHECK(e.inventory().group("ungrouped")->hosts == (std::vector<std::string>{"bastion.example.com", "jump2"}));
        CHECK(readFile(dir / "c").empty());  // not saved yet
        InventoryEditor f;
        f.loadText(dir / "d", "[web]\nweb1\n");
        CHECK(f.addHost("lone", "all", {}).empty());
        CHECK(f.inventory().group("ungrouped")->hosts == (std::vector<std::string>{"lone"}));
    }
    // Validation
    {
        InventoryEditor e;
        e.loadText(dir / "e", kBase);
        CHECK(!e.addGroup("web", "").empty());           // exists
        CHECK(!e.addGroup("all", "").empty());
        CHECK(!e.addGroup("my-group", "").empty());      // Ansible: letters, digits, underscores
        CHECK(!e.addGroup("1st", "").empty());
        CHECK(!e.addGroup("x", "nosuch").empty());
        CHECK(!e.addGroup("x", "ungrouped").empty());
        CHECK(!e.addHost("web1", "web", {}).empty());    // already there
        CHECK(!e.addHost("bad host", "web", {}).empty());
        CHECK(!e.addHost("h", "nosuch", {}).empty());
        CHECK(!e.addHost("h", "web", {{"bad-name", "x"}}).empty());
        CHECK(!e.addHost("h", "web", {{"v", "two\nlines"}}).empty());
        CHECK(!e.addHost("bastion.example.com", "", {}).empty());
        CHECK(e.addHost("web1", "db", {}).empty());     // a host may be in several groups
        CHECK(!e.addHost("web[1:3]", "web", {}).empty());  // web1 and web2 already in web
        CHECK(e.addHost("app[1:3]", "web", {}).empty());
        CHECK(e.inventory().group("web")->hosts.size() == 5);
    }
    // Values with spaces and quotes survive a round trip through the parser
    {
        CHECK_EQ(InventoryEditor::hostLine("h", {{"ansible_ssh_common_args", "-o ProxyJump=\"b c\""}}),
                 std::string("h ansible_ssh_common_args=\"-o ProxyJump=\\\"b c\\\"\""));
        InventoryEditor e;
        e.loadText(dir / "f", "[web]\n");
        CHECK(e.addHost("h", "web", {{"ansible_ssh_common_args", "-o ProxyJump=\"b c\""}, {"x", ""}}).empty());
        const VarMap v = e.inventory().effectiveVars("h");
        CHECK(v.at("ansible_ssh_common_args") == "-o ProxyJump=\"b c\"");
        CHECK(v.count("x") && v.at("x").empty());
    }
    // CRLF files stay CRLF; a missing final newline is added
    {
        InventoryEditor e;
        e.loadText(dir / "g", "[web]\r\nweb1\r\n\r\n[db]\r\ndb1");
        CHECK(e.addHost("web2", "web", {}).empty());
        CHECK(e.save().empty());
        CHECK_EQ(readFile(dir / "g"), std::string("[web]\r\nweb1\r\nweb2\r\n\r\n[db]\r\ndb1\r\n"));
    }
    // Saving keeps the file mode and refuses if the file changed underneath
    {
        const fs::path p = dir / "hosts";
        writeFile(p, kBase);
        chmod(p.c_str(), 0640);
        InventoryEditor e;
        CHECK(e.load(p));
        CHECK(e.addHost("web9", "web", {}).empty());
        CHECK(e.save().empty());
        struct stat st {};
        stat(p.c_str(), &st);
        CHECK((st.st_mode & 0777) == 0640);
        CHECK(readFile(p).find("web9\n") != std::string::npos);

        CHECK(e.addHost("web10", "web", {}).empty());
        writeFile(p, std::string(kBase) + "extra\n");  // someone else edits it
        const std::string err = e.save();
        CHECK(err.find("changed on disk") != std::string::npos);
        CHECK(readFile(p) == std::string(kBase) + "extra\n");
        // No temporary files left behind
        int entries = 0;
        for ([[maybe_unused]] const auto& x : fs::directory_iterator(dir)) ++entries;
        CHECK(entries == 4);  // a, b, g, hosts
    }
    // Directories: edits go to the file that has the group; new groups to the first file
    {
        const fs::path d = dir / "inv.d";
        fs::create_directories(d);
        writeFile(d / "10-web", "[web]\nweb1\n");
        writeFile(d / "20-db", "[db]\ndb1\n");
        writeFile(d / "20-db.bak", "[old]\n");
        InventoryEditor e;
        CHECK(e.load(d));
        CHECK(e.addHost("db2", "db", {}).empty());
        CHECK(e.addGroup("cache", "").empty());
        CHECK(e.save().empty());
        CHECK_EQ(readFile(d / "20-db"), std::string("[db]\ndb1\ndb2\n"));
        CHECK_EQ(readFile(d / "10-web"), std::string("[web]\nweb1\n\n[cache]\n"));
        CHECK(!e.inventory().group("old"));

        const fs::path empty = dir / "empty.d";
        fs::create_directories(empty);
        InventoryEditor n;
        CHECK(!n.load(empty));
        CHECK(n.addGroup("first", "").empty());
        CHECK(n.save().empty());
        CHECK_EQ(readFile(empty / "hosts"), std::string("[first]\n"));
    }

    fs::remove_all(dir);
    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
