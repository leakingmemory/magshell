// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "AuthorizedKeys.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace magshell {

namespace {

constexpr std::string_view kKeyTypes[] = {
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
};

bool isSpace(char c) { return c == ' ' || c == '\t'; }

std::string_view trim(std::string_view s) {
    while (!s.empty() && (isSpace(s.front()) || s.front() == '\r' || s.front() == '\n'))
        s.remove_prefix(1);
    while (!s.empty() && (isSpace(s.back()) || s.back() == '\r' || s.back() == '\n'))
        s.remove_suffix(1);
    return s;
}

std::string_view nextToken(std::string_view& s) {
    std::size_t i = 0;
    while (i < s.size() && !isSpace(s[i])) ++i;
    std::string_view tok = s.substr(0, i);
    s.remove_prefix(i);
    while (!s.empty() && isSpace(s.front())) s.remove_prefix(1);
    return tok;
}

// The options field ends at the first space or tab outside double quotes;
// inside quotes, \" is an escaped quote (as sshd parses it).
bool takeOptions(std::string_view& s, std::string_view& options) {
    bool quoted = false;
    std::size_t i = 0;
    for (; i < s.size(); ++i) {
        const char c = s[i];
        if (!quoted && isSpace(c)) break;
        if (c == '\\' && quoted && i + 1 < s.size() && s[i + 1] == '"') ++i;
        else if (c == '"') quoted = !quoted;
    }
    if (quoted) return false;
    options = s.substr(0, i);
    s.remove_prefix(i);
    while (!s.empty() && isSpace(s.front())) s.remove_prefix(1);
    return true;
}

// Reads an SSH wire-format string (uint32 length + bytes).
bool readString(std::string_view& in, std::string_view& out) {
    if (in.size() < 4) return false;
    const std::uint32_t n = (std::uint32_t(std::uint8_t(in[0])) << 24) |
                            (std::uint32_t(std::uint8_t(in[1])) << 16) |
                            (std::uint32_t(std::uint8_t(in[2])) << 8) | std::uint8_t(in[3]);
    if (in.size() - 4 < n) return false;
    out = in.substr(4, n);
    in.remove_prefix(4 + n);
    return true;
}

int mpintBits(std::string_view v) {
    while (!v.empty() && v.front() == '\0') v.remove_prefix(1);
    if (v.empty()) return 0;
    int bits = static_cast<int>(v.size() - 1) * 8;
    for (unsigned c = std::uint8_t(v.front()); c; c >>= 1) ++bits;
    return bits;
}

constexpr std::array<std::uint32_t, 64> kK = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

constexpr std::uint32_t rotr(std::uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

}  // namespace

std::string sha256(std::string_view data) {
    std::uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::string msg(data);
    const std::uint64_t bitLen = static_cast<std::uint64_t>(data.size()) * 8;
    msg += static_cast<char>(0x80);
    while (msg.size() % 64 != 56) msg += '\0';
    for (int i = 7; i >= 0; --i) msg += static_cast<char>((bitLen >> (i * 8)) & 0xff);

    for (std::size_t off = 0; off < msg.size(); off += 64) {
        std::uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (std::uint32_t(std::uint8_t(msg[off + 4 * i])) << 24) |
                   (std::uint32_t(std::uint8_t(msg[off + 4 * i + 1])) << 16) |
                   (std::uint32_t(std::uint8_t(msg[off + 4 * i + 2])) << 8) |
                   std::uint8_t(msg[off + 4 * i + 3]);
        for (int i = 16; i < 64; ++i) {
            const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const std::uint32_t ch = (e & f) ^ (~e & g);
            const std::uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
            const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t t2 = S0 + maj;
            hh = g, g = f, f = e, e = d + t1, d = c, c = b, b = a, a = t1 + t2;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += hh;
    }

    std::string out;
    for (const std::uint32_t v : h)
        for (int i = 3; i >= 0; --i) out += static_cast<char>((v >> (i * 8)) & 0xff);
    return out;
}

std::string base64EncodeNoPad(std::string_view in) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    unsigned buf = 0;
    int bits = 0;
    for (const char c : in) {
        buf = (buf << 8) | std::uint8_t(c);
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            out += tbl[(buf >> bits) & 63];
        }
    }
    if (bits > 0) out += tbl[(buf << (6 - bits)) & 63];
    return out;
}

std::optional<std::string> base64DecodeStrict(std::string_view in) {
    while (!in.empty() && in.back() == '=') in.remove_suffix(1);
    std::string out;
    unsigned buf = 0;
    int bits = 0;
    for (const char c : in) {
        int v;
        if (c >= 'A' && c <= 'Z') v = c - 'A';
        else if (c >= 'a' && c <= 'z') v = c - 'a' + 26;
        else if (c >= '0' && c <= '9') v = c - '0' + 52;
        else if (c == '+') v = 62;
        else if (c == '/') v = 63;
        else return std::nullopt;
        buf = (buf << 6) | static_cast<unsigned>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((buf >> bits) & 0xff);
        }
    }
    if (bits >= 6) return std::nullopt;  // a lone trailing character
    return out;
}

bool isKnownKeyType(std::string_view type) {
    for (const auto t : kKeyTypes)
        if (t == type) return true;
    return false;
}

std::optional<AuthorizedKey> parseAuthorizedKeyLine(std::string_view line, std::string* error) {
    auto fail = [&](const std::string& why) -> std::optional<AuthorizedKey> {
        if (error) *error = why;
        return std::nullopt;
    };
    if (error) error->clear();
    std::string_view s = trim(line);
    if (s.empty() || s.front() == '#') return std::nullopt;

    AuthorizedKey key;
    std::string_view rest = s;
    std::string_view type = nextToken(rest);
    if (!isKnownKeyType(type)) {
        // Not a key type, so it must be the options field.
        rest = s;
        std::string_view options;
        if (!takeOptions(rest, options)) return fail("unbalanced quotes in options");
        key.options = std::string(options);
        type = nextToken(rest);
        if (!isKnownKeyType(type))
            return fail(type.empty() ? "missing key type"
                                     : "unknown key type '" + std::string(type) + "'");
    }
    key.type = std::string(type);

    const std::string_view blob = nextToken(rest);
    if (blob.empty()) return fail("missing key material");
    const auto material = base64DecodeStrict(blob);
    if (!material || material->empty()) return fail("key material is not valid base64");
    // The material starts with its own type name, which must agree.
    std::string_view wire = *material, inner;
    if (!readString(wire, inner) || inner != type)
        return fail("key material does not match type " + key.type);

    key.blob = std::string(blob);
    key.material = std::move(*material);
    key.comment = std::string(trim(rest));
    return key;
}

AuthorizedKeysFile parseAuthorizedKeys(std::string_view content) {
    AuthorizedKeysFile file;
    int lineNo = 0;
    while (!content.empty()) {
        const std::size_t nl = content.find('\n');
        const std::string_view line = content.substr(0, nl);
        content.remove_prefix(nl == std::string_view::npos ? content.size() : nl + 1);
        ++lineNo;
        std::string error;
        if (auto key = parseAuthorizedKeyLine(line, &error)) {
            key->line = lineNo;
            file.keys.push_back(std::move(*key));
        } else if (!error.empty()) {
            file.invalid.push_back({lineNo, std::string(trim(line)), error});
        }
    }
    return file;
}

std::string sshFingerprint(const std::string& material) {
    return "SHA256:" + base64EncodeNoPad(sha256(material));
}

int sshKeyBits(const std::string& type, const std::string& material) {
    std::string_view in = material, name, a, b;
    if (!readString(in, name)) return 0;
    if (type == "ssh-rsa") {
        // string type, mpint e, mpint n
        return readString(in, a) && readString(in, b) ? mpintBits(b) : 0;
    }
    if (type == "ssh-dss") return readString(in, a) ? mpintBits(a) : 0;  // p
    if (type.find("ed25519") != std::string::npos) return 256;
    if (type.find("nistp256") != std::string::npos) return 256;
    if (type.find("nistp384") != std::string::npos) return 384;
    if (type.find("nistp521") != std::string::npos) return 521;
    return 0;
}

std::string sshKeyAlgorithm(const std::string& type) {
    const bool cert = type.find("-cert-") != std::string::npos;
    std::string alg;
    if (type.rfind("sk-ssh-ed25519", 0) == 0) alg = "ED25519-SK";
    else if (type.rfind("sk-ecdsa", 0) == 0) alg = "ECDSA-SK";
    else if (type.rfind("ssh-ed25519", 0) == 0) alg = "ED25519";
    else if (type.rfind("ecdsa", 0) == 0) alg = "ECDSA";
    else if (type.rfind("ssh-rsa", 0) == 0) alg = "RSA";
    else if (type.rfind("ssh-dss", 0) == 0) alg = "DSA";
    else alg = type;
    return cert ? alg + "-CERT" : alg;
}

}  // namespace magshell
