// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// SSH algorithm audit: classification, negotiation and verdicts.
#include <iostream>
#include <string>

#include "SshAudit.h"

using namespace magshell;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static SshVerdict verdict(SshCategory c, const std::string& n) { return classifySshAlgorithm(c, n).verdict; }

// The lists a stock OpenSSH 10 server sends.
static SshAlgorithms modernServer() {
    SshAlgorithms s;
    s.kex = splitNameList(
        "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,"
        "curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,"
        "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
        "diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com");
    s.hostKey = splitNameList("rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519");
    s.ciphers = splitNameList(
        "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr");
    s.macs = splitNameList(
        "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
        "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
        "hmac-sha2-256,hmac-sha2-512,hmac-sha1");
    return s;
}

// `ssh -G` output of an OpenSSH 10 client (abridged).
static const char* kClientDump =
    "user alice\n"
    "ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr\n"
    "hostkeyalgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256\n"
    "kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
    "macs umac-64-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-256\n"
    "port 22\n";

int main() {
    // Key exchange: post-quantum hybrids, classical, broken
    {
        CHECK(classifySshAlgorithm(SshCategory::Kex, "mlkem768x25519-sha256").postQuantum);
        CHECK(classifySshAlgorithm(SshCategory::Kex, "sntrup761x25519-sha512@openssh.com").postQuantum);
        CHECK(classifySshAlgorithm(SshCategory::Kex, "sntrup761x25519-sha512").postQuantum);
        CHECK(!classifySshAlgorithm(SshCategory::Kex, "curve25519-sha256").postQuantum);
        CHECK(verdict(SshCategory::Kex, "curve25519-sha256") == SshVerdict::Info);
        CHECK(verdict(SshCategory::Kex, "diffie-hellman-group14-sha256") == SshVerdict::Warn);
        CHECK(verdict(SshCategory::Kex, "diffie-hellman-group1-sha1") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Kex, "diffie-hellman-group14-sha1") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Kex, "diffie-hellman-group-exchange-sha1") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Kex, "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Kex, "made-up-kex") == SshVerdict::Unknown);
        CHECK(classifySshAlgorithm(SshCategory::Kex, "kex-strict-s-v00@openssh.com").pseudo);
        CHECK(classifySshAlgorithm(SshCategory::Kex, "ext-info-s").pseudo);
    }
    // Host keys
    {
        CHECK(verdict(SshCategory::HostKey, "ssh-rsa") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::HostKey, "ssh-rsa-cert-v01@openssh.com") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::HostKey, "ssh-dss") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::HostKey, "rsa-sha2-512") == SshVerdict::Good);
        CHECK(verdict(SshCategory::HostKey, "ssh-ed25519-cert-v01@openssh.com") == SshVerdict::Good);
        CHECK(classifySshAlgorithm(SshCategory::HostKey, "ssh-mldsa44-ed25519").postQuantum);
    }
    // Ciphers
    {
        CHECK(verdict(SshCategory::Cipher, "aes256-gcm@openssh.com") == SshVerdict::Good);
        CHECK(verdict(SshCategory::Cipher, "aes256-ctr") == SshVerdict::Good);
        CHECK(verdict(SshCategory::Cipher, "chacha20-poly1305@openssh.com") == SshVerdict::Good);
        CHECK(verdict(SshCategory::Cipher, "aes128-ctr") == SshVerdict::Info);
        for (const char* bad : {"aes128-cbc", "aes256-cbc", "rijndael-cbc@lysator.liu.se", "3des-cbc",
                                "blowfish-cbc", "cast128-cbc", "arcfour", "arcfour256", "none"})
            CHECK(verdict(SshCategory::Cipher, bad) == SshVerdict::Fail);
        CHECK(isAeadCipher("chacha20-poly1305@openssh.com") && isAeadCipher("aes128-gcm@openssh.com"));
        CHECK(!isAeadCipher("aes256-ctr"));
    }
    // MACs: EtM good, encrypt-and-MAC and short tags warn, MD5/truncated fail
    {
        CHECK(verdict(SshCategory::Mac, "hmac-sha2-256-etm@openssh.com") == SshVerdict::Good);
        CHECK(verdict(SshCategory::Mac, "umac-128-etm@openssh.com") == SshVerdict::Good);
        CHECK(verdict(SshCategory::Mac, "hmac-sha2-256") == SshVerdict::Warn);
        CHECK(verdict(SshCategory::Mac, "umac-64-etm@openssh.com") == SshVerdict::Warn);
        CHECK(verdict(SshCategory::Mac, "hmac-sha1") == SshVerdict::Warn);
        CHECK(verdict(SshCategory::Mac, "hmac-md5") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Mac, "hmac-md5-etm@openssh.com") == SshVerdict::Fail);
        CHECK(verdict(SshCategory::Mac, "hmac-sha1-96") == SshVerdict::Fail);
    }
    // Negotiation follows the client's order
    {
        CHECK(negotiateSshAlgorithm({"a", "b", "c"}, {"c", "b"}) == "b");
        CHECK(negotiateSshAlgorithm({"a"}, {"b"}).empty());
    }
    // ssh -V and ssh -G
    {
        CHECK(parseOpenSshVersion("OpenSSH_10.6p2, OpenSSL 3.5.9 29 Sep 2026") == 1006);
        CHECK(parseOpenSshVersion("OpenSSH_9.6p1 Ubuntu-3ubuntu13.5, OpenSSL 3.0.13") == 906);
        CHECK(parseOpenSshVersion("Dropbear v2022.83") == 0);
        const SshAlgorithms c = parseSshConfigDump(kClientDump);
        CHECK(c.kex.size() == 4 && c.kex[0] == "mlkem768x25519-sha256");
        CHECK(c.ciphers.size() == 6 && c.macs.size() == 3 && c.hostKey.size() == 5);
    }
    // Stock modern server and client: post-quantum, no flaws, MAC warnings only
    {
        const auto r = auditSsh(modernServer(), parseSshConfigDump(kClientDump), 1006);
        CHECK(r.quantumResistant && r.serverOffersPostQuantum);
        CHECK(r.kex == "mlkem768x25519-sha256");
        CHECK(r.cipher == "chacha20-poly1305@openssh.com" && r.mac.empty());
        CHECK(r.hostKey == "ssh-ed25519");
        CHECK(r.serverStrictKex && !r.terrapin);
        CHECK(r.fails == 0 && r.warnings > 0);
        CHECK(r.summary().find("post-quantum key exchange, no known flaws") == 0);
        bool sawPseudo = false;
        for (const auto& f : r.findings) sawPseudo |= f.algorithm == "kex-strict-s-v00@openssh.com";
        CHECK(!sawPseudo);
    }
    // Client without post-quantum kex against a server that has it
    {
        SshAlgorithms client = parseSshConfigDump(kClientDump);
        client.kex = {"curve25519-sha256", "mlkem768x25519-sha256"};
        const auto r = auditSsh(modernServer(), client, 1006);
        CHECK(!r.quantumResistant && r.serverOffersPostQuantum && r.kex == "curve25519-sha256");
        CHECK(r.summary().find("NOT post-quantum") == 0);
    }
    // Old server: classical kex only, CBC, SHA-1 host key, no strict kex (Terrapin)
    {
        SshAlgorithms s;
        s.kex = {"curve25519-sha256", "diffie-hellman-group14-sha1", "ext-info-s"};
        s.hostKey = {"ssh-rsa", "rsa-sha2-256"};
        s.ciphers = {"chacha20-poly1305@openssh.com", "aes256-ctr", "aes128-cbc"};
        s.macs = {"hmac-sha2-256-etm@openssh.com", "hmac-sha2-256"};
        const auto r = auditSsh(s, parseSshConfigDump(kClientDump), 1006);
        CHECK(!r.quantumResistant && !r.serverOffersPostQuantum);
        CHECK(r.kex == "curve25519-sha256");
        CHECK(r.terrapin && !r.serverStrictKex);
        // group14-sha1, ssh-rsa, aes128-cbc, Terrapin
        CHECK(r.fails == 4);
        CHECK(r.summary() == "NOT post-quantum: curve25519-sha256, 4 flaws, 1 warning");
    }
    // Strict kex on the server, but a pre-9.6 client negotiating chacha20
    {
        auto r = auditSsh(modernServer(), parseSshConfigDump(kClientDump), 905);
        CHECK(r.terrapin && r.fails == 1);
        r = auditSsh(modernServer(), parseSshConfigDump(kClientDump), 906);
        CHECK(!r.terrapin);
    }
    // Without client information the verdict rests on what the server offers
    {
        const auto r = auditSsh(modernServer(), std::nullopt);
        CHECK(!r.quantumResistant && r.serverOffersPostQuantum && r.kex.empty());
        CHECK(r.summary().find("server offers post-quantum") == 0);
    }
    // Different lists per direction are both audited
    {
        SshAlgorithms s = modernServer();
        s.ciphersS2C = {"aes256-ctr", "3des-cbc"};
        const auto r = auditSsh(s, std::nullopt);
        bool saw3des = false;
        for (const auto& f : r.findings) saw3des |= f.algorithm == "3des-cbc";
        CHECK(saw3des && r.fails == 1);
    }
    // ssh -G command derived from a connect command
    {
        const std::vector<std::string> connect = {"ssh", "-T", "-o", "BatchMode=yes", "-p", "2222", "web1", "/bin/sh -c 'x'"};
        const auto q = sshConfigQueryCommand(connect);
        CHECK((q == std::vector<std::string>{"ssh", "-G", "-T", "-o", "BatchMode=yes", "-p", "2222", "web1"}));
        CHECK(sshConfigQueryCommand({"/bin/sh", "-c", "script"}).empty());
    }
    // captureCommand
    {
        std::string err;
        const auto out = captureCommand({"/bin/echo", "hi"}, std::chrono::seconds(5), &err);
        CHECK(out && *out == "hi\n");
        CHECK(!captureCommand({"/bin/false"}, std::chrono::seconds(5), &err) && !err.empty());
        CHECK(!captureCommand({"/nonexistent/magshell-no-such-program"}, std::chrono::seconds(5), &err));
        CHECK(!captureCommand({"/bin/sleep", "5"}, std::chrono::milliseconds(200), &err) &&
              err.find("in time") != std::string::npos);
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
