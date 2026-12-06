// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Minimal self-contained tests for the inventory parser (no framework needed).
#include <algorithm>
#include <iostream>
#include <string>
#include <vector>

#include "Inventory.h"

using magshell::Inventory;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static bool contains(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

int main() {
    // Host range expansion
    {
        using V = std::vector<std::string>;
        CHECK(Inventory::expandHostPattern("plain.lan") == V{"plain.lan"});
        CHECK(Inventory::expandHostPattern("web[01:03].lan") ==
              (V{"web01.lan", "web02.lan", "web03.lan"}));
        CHECK(Inventory::expandHostPattern("db-[a:c]") == (V{"db-a", "db-b", "db-c"}));
        CHECK(Inventory::expandHostPattern("n[0:10:5]") == (V{"n0", "n5", "n10"}));
        CHECK(Inventory::expandHostPattern("r[1:2]c[1:2]") == (V{"r1c1", "r1c2", "r2c1", "r2c2"}));
    }

    // Full INI inventory
    {
        Inventory inv;
        inv.parseIni(R"(
# comment
loose.example.com

[web]
web[1:2].example.com http_port=8080
proxy.example.com ansible_host="10.0.0.5"  # inline comment

[db]
db1.example.com

[prod:children]
web
db

[prod:vars]
env = production

[standalone]
)");
        CHECK(inv.warnings().empty());
        CHECK(inv.hostCount() == 5);
        CHECK(inv.groupCount() == 4);

        const auto top = inv.topLevelGroups();
        CHECK(top.size() == 3);
        CHECK(contains(top, "prod"));
        CHECK(contains(top, "standalone"));
        CHECK(contains(top, "ungrouped"));
        CHECK(!contains(top, "web"));

        const auto* web = inv.group("web");
        CHECK(web && web->hosts.size() == 3);
        CHECK(inv.hostVars("web1.example.com")->at("http_port") == "8080");
        CHECK(inv.hostVars("proxy.example.com")->at("ansible_host") == "10.0.0.5");

        const auto* prod = inv.group("prod");
        CHECK(prod && prod->children.size() == 2 && prod->vars.at("env") == "production");

        const auto* ungrouped = inv.group("ungrouped");
        CHECK(ungrouped && ungrouped->hosts == std::vector<std::string>{"loose.example.com"});
    }

    // A host listed before any section but later put in a group is not "ungrouped"
    {
        Inventory inv;
        inv.parseIni("h1\n[g]\nh1\n");
        CHECK(!contains(inv.topLevelGroups(), "ungrouped"));
    }

    // Variable inheritance: all:vars < parent group < child group < host
    {
        Inventory inv;
        inv.parseIni(R"(
[all:vars]
ansible_user=everyone
ansible_port=22

[bsd]
fbsd1 ansible_port=2222

[bsd:vars]
ansible_python_interpreter="/usr/local/bin/python3.11"
ansible_user=bsdadmin

[servers:children]
bsd

[servers:vars]
ansible_user=serveradmin
tier=backend
)");
        const auto v = inv.effectiveVars("fbsd1");
        CHECK(v.at("ansible_user") == "bsdadmin");  // child group beats parent
        CHECK(v.at("tier") == "backend");           // inherited from parent
        CHECK(v.at("ansible_port") == "2222");      // host beats groups
        CHECK(v.at("ansible_python_interpreter") == "/usr/local/bin/python3.11");  // unquoted
        CHECK(!contains(inv.topLevelGroups(), "all"));  // [all:vars] doesn't create a group
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
