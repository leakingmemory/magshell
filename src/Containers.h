// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <optional>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

namespace magshell {

struct ContainerInfo {
    std::string runtime;  // docker or podman
    std::string id;       // short id
    std::string name, image, command, created, state, status, ports;
    std::string project;  // compose project
    std::string pod;      // podman pod
    bool running() const { return state == "running"; }
};

struct ContainerRuntime {
    std::string name;
    std::string error;  // empty when it could be listed
    std::vector<ContainerInfo> containers;
};

struct HostContainers {
    std::vector<ContainerRuntime> runtimes;
    std::string user;  // whose containers: podman's are per user
};

// The agent's `containers` reply.
HostContainers parseContainers(const nlohmann::json& result);

// Shell commands for a terminal tab on the host: an interactive shell inside
// the container (bash if it has one, else sh), and its log followed. They
// work under any login shell (sh, bash, csh, ...). nullopt if the runtime or
// id isn't one magshell knows to be safe to put in a command.
std::optional<std::string> containerShellCommand(const ContainerInfo& c);
std::optional<std::string> containerLogsCommand(const ContainerInfo& c);

}  // namespace magshell
