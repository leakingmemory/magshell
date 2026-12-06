// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "Containers.h"

using nlohmann::json;

namespace magshell {

namespace {

std::string text(const json& j, const char* key) {
    const auto it = j.find(key);
    return it != j.end() && it->is_string() ? it->get<std::string>() : std::string();
}

// The runtime and id go into a shell command: only what can't be anything else.
bool safe(const ContainerInfo& c) {
    if (c.runtime != "docker" && c.runtime != "podman") return false;
    if (c.id.empty() || c.id.size() > 64) return false;
    return c.id.find_first_not_of("0123456789abcdef") == std::string::npos;
}

}  // namespace

HostContainers parseContainers(const json& r) {
    HostContainers h;
    h.user = text(r, "user");
    if (const auto rts = r.find("runtimes"); rts != r.end() && rts->is_array())
        for (const auto& rt : *rts) {
            ContainerRuntime runtime;
            runtime.name = text(rt, "name");
            runtime.error = text(rt, "error");
            if (const auto cs = rt.find("containers"); cs != rt.end() && cs->is_array())
                for (const auto& c : *cs) {
                    ContainerInfo info;
                    info.runtime = runtime.name;
                    info.id = text(c, "id");
                    info.name = text(c, "name");
                    info.image = text(c, "image");
                    info.command = text(c, "command");
                    info.created = text(c, "created");
                    info.state = text(c, "state");
                    info.status = text(c, "status");
                    info.ports = text(c, "ports");
                    info.project = text(c, "project");
                    info.pod = text(c, "pod");
                    runtime.containers.push_back(std::move(info));
                }
            h.runtimes.push_back(std::move(runtime));
        }
    return h;
}

std::optional<std::string> containerShellCommand(const ContainerInfo& c) {
    if (!safe(c)) return std::nullopt;
    // `-e TERM` passes the terminal's TERM on; the inner script runs in the
    // container's sh, so only plain single quotes cross the login shell.
    return "exec " + c.runtime + " exec -it -e TERM " + c.id +
           " sh -c 'if command -v bash >/dev/null 2>&1; then exec bash; else exec sh; fi'";
}

std::optional<std::string> containerLogsCommand(const ContainerInfo& c) {
    if (!safe(c)) return std::nullopt;
    return "exec " + c.runtime + " logs -f --tail 500 " + c.id;
}

}  // namespace magshell
