// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace magshell {

// The algorithm lists one side of an SSH connection offers, in preference
// order: from the server's KEXINIT, or from the client's `ssh -G` output.
struct SshAlgorithms {
    std::vector<std::string> kex;
    std::vector<std::string> hostKey;
    std::vector<std::string> ciphers;  // client to server (OpenSSH uses one list both ways)
    std::vector<std::string> macs;
    std::vector<std::string> ciphersS2C;  // only when the server lists differ by direction
    std::vector<std::string> macsS2C;
};

enum class SshVerdict {
    Good,     // no known weakness
    Info,     // fine, worth knowing (e.g. not post-quantum, but nothing broken)
    Warn,     // dated or weak margin, no practical attack known
    Fail,     // known flaw or practical attack
    Unknown,  // not an algorithm this audit knows
};
const char* toString(SshVerdict verdict);

enum class SshCategory { Kex, HostKey, Cipher, Mac };
const char* toString(SshCategory category);

struct SshAlgorithmVerdict {
    SshVerdict verdict = SshVerdict::Unknown;
    std::string note;
    bool postQuantum = false;  // key exchange or signature resistant to a quantum computer
    bool pseudo = false;       // a protocol marker in the kex list (ext-info-s, kex-strict-...)
};
SshAlgorithmVerdict classifySshAlgorithm(SshCategory category, const std::string& name);

// The algorithm SSH picks: the client's first choice that the server also offers.
std::string negotiateSshAlgorithm(const std::vector<std::string>& client,
                                  const std::vector<std::string>& server);
// Ciphers that authenticate on their own; the MAC list is not used with them.
bool isAeadCipher(const std::string& cipher);

// OpenSSH version from `ssh -V` output ("OpenSSH_9.6p1 ..."), as major*100+minor; 0 if unknown.
int parseOpenSshVersion(const std::string& text);
// The algorithm lists from `ssh -G` output.
SshAlgorithms parseSshConfigDump(const std::string& text);
std::vector<std::string> splitNameList(const std::string& list);

struct SshAuditFinding {
    SshCategory category;
    std::string algorithm;
    SshAlgorithmVerdict verdict;
    bool negotiated = false;  // what magshell's ssh client would use with this server
    bool offeredByServer = true;
};

struct SshAuditResult {
    SshAlgorithms server;
    std::optional<SshAlgorithms> client;  // nullopt: not reached through ssh, or ssh -G failed
    std::string clientError;              // why `client` is missing
    std::string banner;                   // the server's identification string
    std::string endpoint;                 // address and port probed
    int clientVersion = 0;                // see parseOpenSshVersion

    // Negotiated with magshell's client (empty if unknown).
    std::string kex, hostKey, cipher, mac;
    bool serverStrictKex = false;  // kex-strict-s-v00@openssh.com: Terrapin countermeasure
    bool serverOffersPostQuantum = false;
    bool quantumResistant = false;  // the negotiated key exchange is post-quantum
    // Exposed to the Terrapin prefix-truncation attack (CVE-2023-48795): a
    // chacha20-poly1305 or CBC+EtM combination is offered without strict kex
    // on both ends.
    bool terrapin = false;
    std::vector<SshAuditFinding> findings;  // every offered algorithm, server order per category
    int fails = 0, warnings = 0;

    // A one-line verdict: "post-quantum, no known flaws", "2 flaws", ...
    std::string summary() const;
};

SshAuditResult auditSsh(SshAlgorithms server, std::optional<SshAlgorithms> client,
                        int clientVersion = 0);

// The ssh invocation that prints the client configuration (`ssh -G`) for a
// connect command made by buildConnectCommand; empty if it doesn't run ssh.
std::vector<std::string> sshConfigQueryCommand(const std::vector<std::string>& connectArgv);

// Runs argv without a shell and returns its stdout and stderr combined, or
// nullopt (with `error` set) if it can't start, fails, or outlives `timeout`.
std::optional<std::string> captureCommand(const std::vector<std::string>& argv,
                                          std::chrono::milliseconds timeout, std::string* error);

}  // namespace magshell
