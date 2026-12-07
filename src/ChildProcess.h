// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace magshell {

// A child process with pipes to its stdin, stdout and stderr, the same on
// POSIX (posix_spawn + poll) and Windows (CreateProcess + reader threads).
// Not thread-safe except where noted: one thread reads, any thread may write.
class ChildProcess {
public:
    struct Options {
        std::vector<std::string> argv;               // argv[0] is looked up in PATH
        std::map<std::string, std::string> env;      // added to (or replacing) ours
        bool mergeStderr = false;                    // stderr goes to the stdout pipe
        bool stdinFromNull = false;                  // no stdin pipe
    };
    enum class Stream { Out, Err };
    struct Output {
        Stream stream;
        std::string data;  // empty: the stream reached end of file
    };

    ChildProcess();
    ~ChildProcess();  // kills the child if it is still running, and reaps it
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    bool start(const Options& options, std::string* error);

    // Writes everything to the child's stdin; false once it can't. Thread-safe.
    bool write(const std::string& data);
    void closeStdin();  // thread-safe

    // Waits up to `timeout` for output and returns what arrived (empty on a
    // timeout). An Output with empty data marks that stream's end.
    std::vector<Output> read(std::chrono::milliseconds timeout);
    bool outputOpen() const;  // stdout or stderr not at end of file yet

    // Both stop the child and anything it started: on POSIX it runs in its own
    // process group, which is signalled; on Windows, kill-on-close job objects.
    void terminate();  // asks it to stop (SIGTERM; on Windows the same as kill)
    void kill();       // forces it to stop. Both are thread-safe.
    // Waits for the child to exit; returns an exit description usable with
    // describeExit(). Call once.
    int wait();
    bool running() const;

    // "exit status 3", "killed by signal 9", ...
    static std::string describeExit(int status);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Platform odds and ends.
std::string selfExecutablePath();  // this program's absolute path, or "" if unknown
void setEnvironmentVariable(const std::string& name, const std::string& value);
void unsetEnvironmentVariable(const std::string& name);
std::string homeDirectory();       // $HOME, or %USERPROFILE% on Windows
// Name of a sibling program: "magshell-keys" or "magshell-keys.exe".
std::string executableName(const std::string& base);
// Running inside a Flatpak sandbox.
bool inFlatpak();
// A host configuration path ("/etc/ansible/hosts") as this process sees it:
// unchanged, or under /run/host inside a Flatpak sandbox.
std::string hostSystemPath(const std::string& path);

}  // namespace magshell
