// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// authorized_keys parsing, key identity and fingerprints.
#include <cstdint>
#include <iostream>
#include <string>

#include "AuthorizedKeys.h"

using namespace magshell;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

static std::string wireString(const std::string& s) {
    const auto n = static_cast<std::uint32_t>(s.size());
    return std::string{char(n >> 24), char((n >> 16) & 0xff), char((n >> 8) & 0xff), char(n & 0xff)} + s;
}

static std::string base64(const std::string& s) {
    std::string out = base64EncodeNoPad(s);
    while (out.size() % 4) out += '=';
    return out;
}

// Expected fingerprints were computed independently with Python's hashlib.
static const char* kEd = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
static const char* kEdFingerprint = "SHA256:ZkAslGjFiUHdGf/WUL8rQvkib4PTvQatUV0OUQSncCA";
static const char* kRsaFingerprint = "SHA256:Pm7PzpEakUwBhd1WcFg9BQvxAmcM0Yfq8DOlnYxSVvk";

int main() {
    // SHA-256 test vectors
    CHECK(base64(sha256("abc")) == "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=");
    CHECK(base64(sha256("")) == "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=");
    CHECK(base64(sha256(std::string(1000, 'a'))).size() == 44);

    std::string rsaN = std::string(1, '\0') + '\xc3' + std::string(383, '\x07');
    const std::string rsaBlob = wireString("ssh-rsa") + wireString(std::string("\x01\x00\x01", 3)) + wireString(rsaN);
    const std::string kRsa = base64(rsaBlob);

    // Plain key with comment
    {
        auto k = parseAuthorizedKeyLine(std::string("ssh-ed25519 ") + kEd + " alice@laptop");
        CHECK(k && k->type == "ssh-ed25519" && k->comment == "alice@laptop" && k->options.empty());
        CHECK(k && sshFingerprint(k->material) == kEdFingerprint);
        CHECK(k && sshKeyBits(k->type, k->material) == 256);
        CHECK(k && sshKeyAlgorithm(k->type) == "ED25519");
    }
    // RSA: size from the modulus
    {
        auto k = parseAuthorizedKeyLine("ssh-rsa " + kRsa + " bob");
        CHECK(k && sshFingerprint(k->material) == kRsaFingerprint);
        CHECK(k && sshKeyBits(k->type, k->material) == 3072);
    }
    // Options, including quoted spaces and escaped quotes; multi-word comment
    {
        const std::string line = std::string("from=\"10.0.0.0/8,192.168.1.1\",command=\"echo \\\"hi there\\\"\",no-pty ") +
                                 "ssh-ed25519 " + kEd + "   Alice's  key (work)  ";
        auto k = parseAuthorizedKeyLine(line);
        CHECK(k && k->options == "from=\"10.0.0.0/8,192.168.1.1\",command=\"echo \\\"hi there\\\"\",no-pty");
        CHECK(k && k->type == "ssh-ed25519" && k->comment == "Alice's  key (work)");
    }
    // No comment, tabs, CRLF
    {
        auto k = parseAuthorizedKeyLine(std::string("\tssh-ed25519\t") + kEd + "\r");
        CHECK(k && k->comment.empty() && k->blob == kEd);
    }
    // Identity ignores comments and options
    {
        auto a = parseAuthorizedKeyLine(std::string("ssh-ed25519 ") + kEd + " alice@laptop");
        auto b = parseAuthorizedKeyLine(std::string("no-agent-forwarding ssh-ed25519 ") + kEd + " Alice (typed)");
        auto c = parseAuthorizedKeyLine("ssh-rsa " + kRsa + " alice@laptop");
        CHECK(a && b && c && a->identity() == b->identity() && a->identity() != c->identity());
    }
    // Invalid lines
    {
        std::string err;
        CHECK(!parseAuthorizedKeyLine("", &err) && err.empty());
        CHECK(!parseAuthorizedKeyLine("   # a comment", &err) && err.empty());
        CHECK(!parseAuthorizedKeyLine("ssh-ed25519", &err) && !err.empty());
        CHECK(!parseAuthorizedKeyLine("ssh-ed25519 not*base64", &err) && err.find("base64") != std::string::npos);
        // Material for a different type than declared
        CHECK(!parseAuthorizedKeyLine(std::string("ssh-rsa ") + kEd, &err) && err.find("match") != std::string::npos);
        CHECK(!parseAuthorizedKeyLine("no-pty foo-key AAAA", &err) && err.find("unknown key type") != std::string::npos);
        CHECK(!parseAuthorizedKeyLine("command=\"unterminated ssh-ed25519 AAAA", &err) && err.find("quotes") != std::string::npos);
    }
    // Whole file
    {
        const std::string content = std::string("# keys\n\nssh-ed25519 ") + kEd + " one\ngarbage here\n" +
                                    "ssh-rsa " + kRsa + " two";  // no final newline
        const auto f = parseAuthorizedKeys(content);
        CHECK(f.keys.size() == 2);
        CHECK(f.keys.size() == 2 && f.keys[0].line == 3 && f.keys[1].line == 5);
        CHECK(f.invalid.size() == 1 && f.invalid[0].line == 4 && f.invalid[0].text == "garbage here");
    }

    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
