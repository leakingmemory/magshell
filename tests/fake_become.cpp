// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Stand-in for sudo and su (chosen by the name it is run as) for
// connection_test. Behaves like the real ones without a terminal: sudo -S
// prompts on stderr and retries, OpenPAM's su prompts on stdout and quits.
// The password is "s3cret"; FAKE_NOPASSWD=1 skips sudo's prompt (NOPASSWD).
// Runs the command as the current user. sudo drops SSH_CONNECTION like env_reset.
#include <cstdlib>
#include <cstring>
#include <string>

#include <unistd.h>

namespace {

// Reads one line byte by byte, like the real tools: what follows on stdin
// belongs to the command.
bool readLine(std::string& line) {
    line.clear();
    char c;
    while (read(STDIN_FILENO, &c, 1) == 1) {
        if (c == '\n') return true;
        line += c;
    }
    return false;
}

void put(int fd, const std::string& s) {
    if (write(fd, s.data(), s.size()) < 0) std::exit(1);
}

}  // namespace

int main(int argc, char** argv) {
    const char* slash = std::strrchr(argv[0], '/');
    const std::string name = slash ? slash + 1 : argv[0];
    std::string line;

    if (name == "su") {  // su USER -c COMMAND
        if (argc != 4 || std::strcmp(argv[2], "-c") != 0) {
            put(2, "fake su: bad usage\n");
            return 2;
        }
        put(1, "Password:");
        if (!readLine(line) || line != "s3cret") {
            put(2, "su: Sorry\n");
            return 1;
        }
        execl("/bin/sh", "sh", "-c", argv[3], static_cast<char*>(nullptr));
        return 127;
    }

    // sudo -S -p PROMPT -u USER COMMAND...
    std::string prompt = "Password:";
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; ++i) {
        if (!std::strcmp(argv[i], "-p") && i + 1 < argc) prompt = argv[++i];
        else if (!std::strcmp(argv[i], "-u") && i + 1 < argc) ++i;
    }
    if (i >= argc) return 2;
    const char* nopasswd = std::getenv("FAKE_NOPASSWD");
    for (int tries = 0; !(nopasswd && !std::strcmp(nopasswd, "1")); ) {
        put(2, prompt);
        if (!readLine(line)) return 1;
        if (line == "s3cret") break;
        put(2, "Sorry, try again.\n");
        if (++tries == 3) return 1;
    }
    unsetenv("SSH_CONNECTION");  // env_reset drops it, as real sudo does
    execvp(argv[i], argv + i);
    return 127;
}
