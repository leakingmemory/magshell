// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace magshell {

// One public key line of an OpenSSH authorized_keys file:
//   [options] type base64-key-material [comment]
struct AuthorizedKey {
    int line = 0;          // 1-based line number in the file
    std::string options;   // e.g. from="10.0.0.0/8",no-pty (empty if none)
    std::string type;      // e.g. ssh-ed25519
    std::string blob;      // the base64 key material as written
    std::string material;  // decoded key material
    std::string comment;   // free text, often user@host; not part of the key's identity

    // Keys are the same key if type and material match; options and comments
    // are per-file decorations that may differ (and be typed by hand).
    std::string identity() const { return type + '\0' + material; }
};

struct AuthorizedKeysFile {
    std::vector<AuthorizedKey> keys;
    struct Invalid {
        int line;
        std::string text;
        std::string error;
    };
    std::vector<Invalid> invalid;  // non-blank, non-comment lines that aren't keys
};

// Parses one line; returns nullopt for blank/comment lines and for invalid
// lines (with `error` set for the latter).
std::optional<AuthorizedKey> parseAuthorizedKeyLine(std::string_view line, std::string* error = nullptr);
AuthorizedKeysFile parseAuthorizedKeys(std::string_view content);

bool isKnownKeyType(std::string_view type);
// "SHA256:<base64>" as printed by ssh-keygen -l.
std::string sshFingerprint(const std::string& material);
// Key size in bits (RSA/DSA modulus, curve size), or 0 if unknown.
int sshKeyBits(const std::string& type, const std::string& material);
// Short algorithm name as ssh-keygen -l shows it: RSA, ED25519, ECDSA, ED25519-SK, ...
std::string sshKeyAlgorithm(const std::string& type);

std::string sha256(std::string_view data);  // raw 32-byte digest
std::string base64EncodeNoPad(std::string_view data);
std::optional<std::string> base64DecodeStrict(std::string_view text);

}  // namespace magshell
