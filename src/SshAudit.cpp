#include "SshAudit.h"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace magshell {

namespace {

bool startsWith(const std::string& s, const std::string& prefix) {
    return s.compare(0, prefix.size(), prefix) == 0;
}

bool endsWith(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool contains(const std::vector<std::string>& list, const std::string& name) {
    return std::find(list.begin(), list.end(), name) != list.end();
}

SshAlgorithmVerdict v(SshVerdict verdict, std::string note, bool pq = false) {
    SshAlgorithmVerdict r;
    r.verdict = verdict;
    r.note = std::move(note);
    r.postQuantum = pq;
    return r;
}

SshAlgorithmVerdict classifyKex(const std::string& n) {
    if (n == "ext-info-s" || n == "ext-info-c" || startsWith(n, "kex-strict-") ||
        n == "ext-info-in-auth@openssh.com" || startsWith(n, "kex-guess")) {
        SshAlgorithmVerdict r = v(SshVerdict::Info, "protocol extension marker, not a key exchange");
        r.pseudo = true;
        return r;
    }
    if (n == "mlkem768x25519-sha256")
        return v(SshVerdict::Good, "hybrid ML-KEM-768 (FIPS 203) + X25519: post-quantum", true);
    if (n == "mlkem768nistp256-sha256" || n == "mlkem1024nistp384-sha384")
        return v(SshVerdict::Good, "hybrid ML-KEM (FIPS 203) + NIST ECDH: post-quantum", true);
    if (n == "sntrup761x25519-sha512" || n == "sntrup761x25519-sha512@openssh.com")
        return v(SshVerdict::Good, "hybrid Streamlined NTRU Prime + X25519: post-quantum", true);

    if (n == "diffie-hellman-group1-sha1")
        return v(SshVerdict::Fail, "1024-bit group within reach of precomputation (Logjam), and SHA-1");
    if (n == "diffie-hellman-group14-sha1" || n == "diffie-hellman-group-exchange-sha1" ||
        n == "rsa1024-sha1" || (startsWith(n, "gss-") && n.find("sha1-") != std::string::npos))
        return v(SshVerdict::Fail, "SHA-1 exchange hash, which has practical collision attacks");

    const std::string classical = "classical: a future quantum computer could decrypt recorded sessions";
    if (n == "curve25519-sha256" || n == "curve25519-sha256@libssh.org" || n == "curve448-sha512" ||
        n == "diffie-hellman-group16-sha512" || n == "diffie-hellman-group18-sha512" ||
        n == "diffie-hellman-group-exchange-sha256")
        return v(SshVerdict::Info, classical);
    if (startsWith(n, "ecdh-sha2-nistp"))
        return v(SshVerdict::Info, classical + "; NIST curve");
    if (n == "diffie-hellman-group14-sha256" || n == "rsa2048-sha256")
        return v(SshVerdict::Warn, "2048-bit: only about 112 bits of security; " + classical);
    if (startsWith(n, "gss-"))
        return v(SshVerdict::Info, "GSSAPI key exchange; " + classical);
    return v(SshVerdict::Unknown, "not known to this audit");
}

SshAlgorithmVerdict classifyHostKey(const std::string& n) {
    std::string base = n;
    if (const auto p = base.find("-cert-v01@openssh.com"); p != std::string::npos) base.erase(p, 21);
    else if (endsWith(base, "-cert")) base.erase(base.size() - 5);

    if (startsWith(base, "ssh-mldsa"))
        return v(SshVerdict::Good, "hybrid ML-DSA (FIPS 204) signature: post-quantum", true);
    if (base == "ssh-dss")
        return v(SshVerdict::Fail, "DSA: 1024-bit keys and SHA-1 signatures; removed from OpenSSH");
    if (base == "ssh-rsa" || base == "x509v3-ssh-rsa")
        return v(SshVerdict::Fail, "RSA with SHA-1 signatures, which have practical collision attacks");
    if (base == "ssh-ed25519" || base == "sk-ssh-ed25519@openssh.com" || base == "ssh-ed448")
        return v(SshVerdict::Good, "");
    if (base == "rsa-sha2-256" || base == "rsa-sha2-512")
        return v(SshVerdict::Good, "strength depends on the RSA key size");
    if (startsWith(base, "ecdsa-sha2-nistp") || startsWith(base, "sk-ecdsa-sha2-nistp") ||
        startsWith(base, "webauthn-sk-ecdsa-sha2-nistp"))
        return v(SshVerdict::Good, "NIST curve");
    return v(SshVerdict::Unknown, "not known to this audit");
}

SshAlgorithmVerdict classifyCipher(const std::string& n) {
    const std::string pqNote = "128-bit key: post-quantum guidance (CNSA 2.0) asks for 256-bit";
    if (n == "chacha20-poly1305@openssh.com")
        return v(SshVerdict::Good, "needs strict key exchange on both ends against Terrapin");
    if (n == "aes256-gcm@openssh.com" || n == "AEAD_AES_256_GCM" || n == "aes256-ctr")
        return v(SshVerdict::Good, "");
    if (n == "aes128-gcm@openssh.com" || n == "AEAD_AES_128_GCM" || n == "aes128-ctr")
        return v(SshVerdict::Info, pqNote);
    if (n == "aes192-ctr")
        return v(SshVerdict::Info, "192-bit key: post-quantum guidance (CNSA 2.0) asks for 256-bit");
    if (n == "none") return v(SshVerdict::Fail, "no encryption");
    if (startsWith(n, "arcfour")) return v(SshVerdict::Fail, "RC4: biased keystream");
    if (startsWith(n, "3des") || startsWith(n, "blowfish") || startsWith(n, "cast128") ||
        startsWith(n, "idea") || startsWith(n, "des"))
        return v(SshVerdict::Fail, "64-bit block cipher: birthday attacks (Sweet32)");
    if (endsWith(n, "-cbc") || n == "rijndael-cbc@lysator.liu.se")
        return v(SshVerdict::Fail, "CBC mode: plaintext recovery (CVE-2008-5161); Terrapin with EtM MACs");
    return v(SshVerdict::Unknown, "not known to this audit");
}

SshAlgorithmVerdict classifyMac(const std::string& n) {
    const bool etm = endsWith(n, "-etm@openssh.com");
    std::string base = etm ? n.substr(0, n.size() - 16) : n;
    if (base == "umac-64" || base == "umac-128") base += "@openssh.com";  // umac-64-etm@openssh.com
    const std::string em = "encrypt-and-MAC: authenticates the plaintext, not the ciphertext";

    if (n == "none") return v(SshVerdict::Fail, "no integrity protection");
    if (startsWith(base, "hmac-md5")) return v(SshVerdict::Fail, "MD5");
    if (endsWith(base, "-96")) return v(SshVerdict::Fail, "truncated 96-bit SHA-1/MD5 tag");
    if (base == "hmac-sha2-256" || base == "hmac-sha2-512" || base == "umac-128@openssh.com" ||
        base == "hmac-sha2-256-96" || base == "hmac-sha2-512-96")
        return etm ? v(SshVerdict::Good, "") : v(SshVerdict::Warn, em);
    if (base == "umac-64@openssh.com")
        return v(SshVerdict::Warn, etm ? "64-bit tag" : "64-bit tag; " + em);
    if (base == "hmac-sha1")
        return v(SshVerdict::Warn, etm ? "SHA-1 (no practical attack on HMAC-SHA1, but deprecated)"
                                       : "SHA-1 (no practical attack on HMAC-SHA1, but deprecated); " + em);
    if (startsWith(base, "hmac-ripemd160"))
        return v(SshVerdict::Warn, etm ? "RIPEMD-160: dated" : "RIPEMD-160: dated; " + em);
    return v(SshVerdict::Unknown, "not known to this audit");
}

// Orders `a` then whatever of `b` isn't in it.
std::vector<std::string> unionOf(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    std::vector<std::string> out = a;
    for (const auto& x : b)
        if (!contains(out, x)) out.push_back(x);
    return out;
}

bool isCbc(const std::string& cipher) {
    return endsWith(cipher, "-cbc") || cipher == "rijndael-cbc@lysator.liu.se";
}

}  // namespace

const char* toString(SshVerdict verdict) {
    switch (verdict) {
    case SshVerdict::Good: return "good";
    case SshVerdict::Info: return "info";
    case SshVerdict::Warn: return "warning";
    case SshVerdict::Fail: return "flaw";
    case SshVerdict::Unknown: return "unknown";
    }
    return "?";
}

const char* toString(SshCategory category) {
    switch (category) {
    case SshCategory::Kex: return "key exchange";
    case SshCategory::HostKey: return "host key";
    case SshCategory::Cipher: return "cipher";
    case SshCategory::Mac: return "MAC";
    }
    return "?";
}

SshAlgorithmVerdict classifySshAlgorithm(SshCategory category, const std::string& name) {
    switch (category) {
    case SshCategory::Kex: return classifyKex(name);
    case SshCategory::HostKey: return classifyHostKey(name);
    case SshCategory::Cipher: return classifyCipher(name);
    case SshCategory::Mac: return classifyMac(name);
    }
    return {};
}

std::string negotiateSshAlgorithm(const std::vector<std::string>& client,
                                  const std::vector<std::string>& server) {
    for (const auto& c : client)
        if (contains(server, c)) return c;
    return {};
}

bool isAeadCipher(const std::string& cipher) {
    return cipher == "chacha20-poly1305@openssh.com" || endsWith(cipher, "-gcm@openssh.com") ||
           startsWith(cipher, "AEAD_");
}

int parseOpenSshVersion(const std::string& text) {
    const auto p = text.find("OpenSSH_");
    if (p == std::string::npos) return 0;
    int major = 0, minor = 0;
    if (std::sscanf(text.c_str() + p + 8, "%d.%d", &major, &minor) < 1) return 0;
    return major * 100 + minor;
}

std::vector<std::string> splitNameList(const std::string& list) {
    std::vector<std::string> out;
    std::string cur;
    for (const char c : list) {
        if (c == ',') {
            if (!cur.empty()) out.push_back(std::move(cur));
            cur.clear();
        } else if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
            cur += c;
        }
    }
    if (!cur.empty()) out.push_back(std::move(cur));
    return out;
}

SshAlgorithms parseSshConfigDump(const std::string& text) {
    SshAlgorithms a;
    std::istringstream in(text);
    std::string line;
    while (std::getline(in, line)) {
        const auto sp = line.find(' ');
        if (sp == std::string::npos) continue;
        const std::string key = line.substr(0, sp), value = line.substr(sp + 1);
        if (key == "kexalgorithms") a.kex = splitNameList(value);
        else if (key == "hostkeyalgorithms") a.hostKey = splitNameList(value);
        else if (key == "ciphers") a.ciphers = splitNameList(value);
        else if (key == "macs") a.macs = splitNameList(value);
    }
    return a;
}

std::string SshAuditResult::summary() const {
    std::string s;
    if (client) {
        if (quantumResistant) s = "post-quantum key exchange";
        else if (kex.empty()) s = "no common key exchange";
        else if (serverOffersPostQuantum) s = "NOT post-quantum: the server offers it, but ssh picks " + kex;
        else s = "NOT post-quantum: " + kex;
    } else {
        s = serverOffersPostQuantum ? "server offers post-quantum key exchange"
                                    : "NOT post-quantum: the server offers no post-quantum key exchange";
    }
    if (fails == 0) s += ", no known flaws";
    else s += ", " + std::to_string(fails) + (fails == 1 ? " flaw" : " flaws");
    if (warnings) s += ", " + std::to_string(warnings) + (warnings == 1 ? " warning" : " warnings");
    return s;
}

SshAuditResult auditSsh(SshAlgorithms server, std::optional<SshAlgorithms> client, int clientVersion) {
    SshAuditResult r;
    r.server = std::move(server);
    r.client = std::move(client);
    r.clientVersion = clientVersion;
    const SshAlgorithms& s = r.server;

    const auto ciphers = unionOf(s.ciphers, s.ciphersS2C);
    const auto macs = unionOf(s.macs, s.macsS2C);
    r.serverStrictKex = contains(s.kex, "kex-strict-s-v00@openssh.com");

    if (r.client) {
        const SshAlgorithms& c = *r.client;
        r.kex = negotiateSshAlgorithm(c.kex, s.kex);
        r.hostKey = negotiateSshAlgorithm(c.hostKey, s.hostKey);
        r.cipher = negotiateSshAlgorithm(c.ciphers, s.ciphers);
        if (!r.cipher.empty() && !isAeadCipher(r.cipher)) r.mac = negotiateSshAlgorithm(c.macs, s.macs);
    }

    auto add = [&](SshCategory cat, const std::vector<std::string>& list, const std::string& chosen) {
        for (const auto& name : list) {
            SshAuditFinding f{cat, name, classifySshAlgorithm(cat, name)};
            if (f.verdict.pseudo) continue;
            f.negotiated = name == chosen;
            if (cat == SshCategory::Kex && f.verdict.postQuantum) r.serverOffersPostQuantum = true;
            r.findings.push_back(std::move(f));
        }
    };
    add(SshCategory::Kex, s.kex, r.kex);
    add(SshCategory::HostKey, s.hostKey, r.hostKey);
    add(SshCategory::Cipher, ciphers, r.cipher);
    add(SshCategory::Mac, macs, r.mac);
    r.quantumResistant = r.client && !r.kex.empty() && classifyKex(r.kex).postQuantum;

    // Terrapin (CVE-2023-48795): chacha20-poly1305, or CBC with an EtM MAC,
    // lets a man in the middle drop packets at the start of the encrypted
    // channel unless both ends use strict key exchange (OpenSSH 9.6+).
    const bool chacha = contains(ciphers, "chacha20-poly1305@openssh.com");
    const bool cbcEtm = std::any_of(ciphers.begin(), ciphers.end(), isCbc) &&
                        std::any_of(macs.begin(), macs.end(),
                                    [](const std::string& m) { return endsWith(m, "-etm@openssh.com"); });
    if (chacha || cbcEtm) {
        std::string note;
        if (!r.serverStrictKex) {
            note = "server offers " + std::string(chacha ? "chacha20-poly1305" : "CBC with EtM MACs") +
                   " without strict key exchange";
        } else if (r.client && clientVersion > 0 && clientVersion < 906 &&
                   (r.cipher == "chacha20-poly1305@openssh.com" ||
                    (isCbc(r.cipher) && endsWith(r.mac, "-etm@openssh.com")))) {
            note = "the local OpenSSH client is older than 9.6 and lacks strict key exchange";
        }
        if (!note.empty()) {
            r.terrapin = true;
            for (auto& f : r.findings)
                if (f.category == SshCategory::Cipher &&
                    (f.algorithm == "chacha20-poly1305@openssh.com" || (cbcEtm && isCbc(f.algorithm))))
                    f.verdict.note += f.verdict.note.empty() ? "exposed to Terrapin here" : "; exposed to Terrapin here";
            SshAuditFinding f{SshCategory::Cipher, "Terrapin (CVE-2023-48795)",
                              v(SshVerdict::Fail, "prefix truncation: " + note)};
            f.offeredByServer = false;
            r.findings.push_back(std::move(f));
        }
    }

    for (const auto& f : r.findings) {
        if (f.verdict.verdict == SshVerdict::Fail) ++r.fails;
        else if (f.verdict.verdict == SshVerdict::Warn) ++r.warnings;
    }
    return r;
}

std::vector<std::string> sshConfigQueryCommand(const std::vector<std::string>& connectArgv) {
    // buildConnectCommand: ssh -T <options...> <target> <remote command>
    if (connectArgv.size() < 4 || connectArgv[1] != "-T") return {};
    std::vector<std::string> out{connectArgv[0], "-G"};
    out.insert(out.end(), connectArgv.begin() + 1, connectArgv.end() - 1);
    return out;
}

std::optional<std::string> captureCommand(const std::vector<std::string>& argv,
                                          std::chrono::milliseconds timeout, std::string* error) {
    auto fail = [&](std::string msg) -> std::optional<std::string> {
        if (error) *error = std::move(msg);
        return std::nullopt;
    };
    if (argv.empty()) return fail("no command");
    int out[2];
    if (pipe2(out, O_CLOEXEC) != 0) return fail(std::string("pipe: ") + std::strerror(errno));

    std::vector<char*> args;
    for (const auto& a : argv) args.push_back(const_cast<char*>(a.c_str()));
    args.push_back(nullptr);

    const pid_t pid = fork();
    if (pid < 0) {
        close(out[0]), close(out[1]);
        return fail(std::string("fork: ") + std::strerror(errno));
    }
    if (pid == 0) {
        const int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) dup2(devnull, 0);
        dup2(out[1], 1);
        dup2(out[1], 2);
        execvp(args[0], args.data());
        _exit(127);
    }
    close(out[1]);

    std::string text;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    bool timedOut = false;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (left.count() <= 0) {
            timedOut = true;
            break;
        }
        pollfd p{out[0], POLLIN, 0};
        const int n = poll(&p, 1, static_cast<int>(left.count()));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            timedOut = n == 0;
            break;
        }
        char buf[4096];
        const ssize_t got = read(out[0], buf, sizeof buf);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        if (text.size() < (1u << 20)) text.append(buf, static_cast<std::size_t>(got));
    }
    close(out[0]);
    if (timedOut) kill(pid, SIGKILL);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

    if (timedOut) return fail(argv[0] + " did not finish in time");
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127 && text.empty())
        return fail("could not run " + argv[0]);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        return fail(argv[0] + " failed" + (text.empty() ? std::string() : ": " + text));
    }
    return text;
}

}  // namespace magshell
