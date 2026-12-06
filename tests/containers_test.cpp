// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Containers: parsing the agent's reply, and the commands for a terminal tab.
#include <iostream>
#include <string>

#include "Containers.h"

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

int main() {
    const json r = json::parse(R"J({"user":"root","runtimes":[
      {"name":"docker","containers":[
        {"id":"4f2a9c1b7d3e","name":"web-nginx-1","image":"nginx:1.27","command":"nginx","created":"2026-11-30",
         "state":"running","status":"Up 6 days","ports":"0.0.0.0:80->80/tcp","project":"web","pod":""},
        {"id":"aa11bb22cc33","name":"olddb","image":"postgres:16","state":"exited","status":"Exited (0)"}]},
      {"name":"podman","error":"cannot connect","containers":[]}]})J");
    const HostContainers h = parseContainers(r);
    CHECK(h.user == "root" && h.runtimes.size() == 2);
    CHECK(h.runtimes[0].containers.size() == 2 && h.runtimes[1].error == "cannot connect");
    const ContainerInfo& web = h.runtimes[0].containers[0];
    CHECK(web.runtime == "docker" && web.name == "web-nginx-1" && web.project == "web" && web.running());
    CHECK(!h.runtimes[0].containers[1].running() && h.runtimes[0].containers[1].command.empty());

    CHECK(containerShellCommand(web) ==
          "exec docker exec -it -e TERM 4f2a9c1b7d3e sh -c "
          "'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'");
    CHECK(containerLogsCommand(web) == "exec docker logs -f --tail 500 4f2a9c1b7d3e");
    ContainerInfo p = web;
    p.runtime = "podman";
    CHECK(containerShellCommand(p)->rfind("exec podman exec -it", 0) == 0);

    // Nothing that could be anything but a runtime and an id goes into a command.
    ContainerInfo bad = web;
    bad.id = "abc; rm -rf /";
    CHECK(!containerShellCommand(bad) && !containerLogsCommand(bad));
    bad = web;
    bad.runtime = "sh";
    CHECK(!containerShellCommand(bad));
    bad = web;
    bad.id = "";
    CHECK(!containerLogsCommand(bad));
    bad.id = "ABCDEF";  // ids are lower-case hex
    CHECK(!containerLogsCommand(bad));

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
