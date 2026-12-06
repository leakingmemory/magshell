// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// magshell-keys: reads key files on magshell's behalf and prints only their
// public information as JSON, so magshell itself needs no access to ~/.ssh.
//
//   magshell-keys                     scan ~/.ssh
//   magshell-keys --dir DIR           scan DIR
//   magshell-keys --private-file PATH describe one private key
//   magshell-keys --public-file PATH  the public keys in one file
//
// Prints {"private": [...], "public": [...]} and exits 0, or {"error": "..."}
// and exits 1. Nothing goes to stderr; magshell reads stdout only.
#include <cstdio>
#include <cstdlib>
#include <string>

#include "ChildProcess.h"
#include "KeyScan.h"

using namespace magshell;

static int reply(const std::string& json, int code) {
    std::fwrite(json.data(), 1, json.size(), stdout);
    std::fputc('\n', stdout);
    return std::fflush(stdout) == 0 ? code : 1;
}

int main(int argc, char** argv) {
    const std::string mode = argc >= 2 ? argv[1] : "";
    if (argc == 1 || (argc == 3 && mode == "--dir")) {
        std::string dir;
        if (argc == 3) {
            dir = argv[2];
        } else {
            const std::string home = homeDirectory();
            if (home.empty()) return reply(keyScanErrorJson("no home directory (HOME is not set)"), 1);
            dir = home + "/.ssh";
        }
        return reply(keyScanToJson(scanKeyDirectory(dir)), 0);
    }
    if (argc == 3 && mode == "--private-file") {
        std::string error;
        auto key = inspectPrivateKeyFile(argv[2], &error);
        if (!key) return reply(keyScanErrorJson(error), 1);
        KeyScan scan;
        scan.privateKeys.push_back(std::move(*key));
        return reply(keyScanToJson(scan), 0);
    }
    if (argc == 3 && mode == "--public-file") {
        std::string error;
        auto file = readPublicKeyFile(argv[2], &error);
        if (!file) return reply(keyScanErrorJson(error), 1);
        KeyScan scan;
        scan.publicFiles.push_back(std::move(*file));
        return reply(keyScanToJson(scan), 0);
    }
    return reply(keyScanErrorJson("usage: magshell-keys [--dir DIR | --private-file PATH | --public-file PATH]"), 2);
}
