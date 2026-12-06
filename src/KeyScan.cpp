// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "KeyScan.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>

#include <nlohmann/json.hpp>

#include "ChildProcess.h"  // platform helpers
#include "SshAudit.h"     // captureCommand

#ifndef MAGSHELL_LIBEXECDIR
#define MAGSHELL_LIBEXECDIR "/usr/local/libexec"
#endif

namespace fs = std::filesystem;
using nlohmann::json;

namespace magshell {

namespace {

constexpr std::uintmax_t kMaxKeyFile = 64 * 1024;

bool readSmall(const fs::path& p, std::string& out, std::string* error) {
    std::error_code ec;
    if (!fs::is_regular_file(p, ec)) {
        if (error) *error = p.string() + ": not a regular file";
        return false;
    }
    if (fs::file_size(p, ec) > kMaxKeyFile || ec) {
        if (error) *error = p.string() + ": too large for a key file";
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        if (error) *error = p.string() + ": cannot read it";
        return false;
    }
    out.assign(std::istreambuf_iterator<char>(in), {});
    return true;
}

std::string publicLine(const AuthorizedKey& k) {
    std::string line = k.type + " " + k.blob;
    if (!k.comment.empty()) line += " " + k.comment;
    return line;
}

}  // namespace

// ---------------------------------------------------------------- helper side

std::optional<LocalPrivateKey> inspectPrivateKeyFile(const std::string& path, std::string* error) {
    std::string text;
    if (!readSmall(path, text, error)) return std::nullopt;
    const auto info = inspectPrivateKey(text);
    std::fill(text.begin(), text.end(), '\0');  // don't keep it around
    if (!info) {
        if (error) *error = fs::path(path).filename().string() + " is not a private key";
        return std::nullopt;
    }
    LocalPrivateKey k;
    k.path = path;
    k.name = fs::path(path).filename().string();
    k.info = *info;
    k.publicBlob = info->publicBlob;
    std::string pubText;
    if (readSmall(path + ".pub", pubText, nullptr)) {
        if (auto pub = parseAuthorizedKeyLine(pubText.substr(0, pubText.find('\n')))) {
            if (k.publicBlob.empty()) k.publicBlob = pub->material;
            if (pub->material == k.publicBlob) k.comment = pub->comment;
        }
    }
    return k;
}

std::optional<PublicKeyFile> readPublicKeyFile(const std::string& path, std::string* error) {
    std::string text;
    if (!readSmall(path, text, error)) return std::nullopt;
    if (inspectPrivateKey(text)) {
        std::fill(text.begin(), text.end(), '\0');
        if (error) *error = fs::path(path).filename().string() + " is a private key; choose its .pub file instead";
        return std::nullopt;
    }
    PublicKeyFile f;
    f.path = path;
    f.name = fs::path(path).filename().string();
    f.keys = parseAuthorizedKeys(text).keys;
    if (f.keys.empty()) {
        if (error) *error = f.name + " contains no public keys";
        return std::nullopt;
    }
    return f;
}

KeyScan scanKeyDirectory(const std::string& dir) {
    KeyScan scan;
    std::vector<fs::path> paths;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(dir, ec)) paths.push_back(entry.path());
    std::sort(paths.begin(), paths.end());
    for (const auto& p : paths) {
        if (p.extension() == ".pub") {
            if (auto f = readPublicKeyFile(p.string(), nullptr)) scan.publicFiles.push_back(std::move(*f));
        } else if (auto k = inspectPrivateKeyFile(p.string(), nullptr)) {
            scan.privateKeys.push_back(std::move(*k));
        }
    }
    return scan;
}

std::string keyScanToJson(const KeyScan& scan) {
    json out = {{"private", json::array()}, {"public", json::array()}};
    for (const auto& k : scan.privateKeys) {
        std::string blob = base64EncodeNoPad(k.publicBlob);
        while (blob.size() % 4) blob += '=';
        out["private"].push_back({{"path", k.path},
                                  {"name", k.name},
                                  {"format", k.info.format},
                                  {"encrypted", k.info.encrypted},
                                  {"public", k.publicBlob.empty() ? "" : blob},
                                  {"comment", k.comment}});
    }
    for (const auto& f : scan.publicFiles) {
        json keys = json::array();
        for (const auto& k : f.keys) keys.push_back(publicLine(k));
        out["public"].push_back({{"path", f.path}, {"name", f.name}, {"keys", keys}});
    }
    // Comments and names are arbitrary bytes; never fail on them.
    return out.dump(-1, ' ', false, json::error_handler_t::replace);
}

std::string keyScanErrorJson(const std::string& error) {
    return json{{"error", error}}.dump(-1, ' ', false, json::error_handler_t::replace);
}

// ---------------------------------------------------------------- magshell side

std::optional<KeyScan> keyScanFromJson(const std::string& text, std::string* error) {
    auto fail = [&](std::string msg) -> std::optional<KeyScan> {
        if (error) *error = std::move(msg);
        return std::nullopt;
    };
    json j;
    try {
        j = json::parse(text);
    } catch (const std::exception& e) {
        return fail(std::string("unreadable answer from magshell-keys: ") + e.what());
    }
    if (!j.is_object()) return fail("unreadable answer from magshell-keys");
    if (j.contains("error")) return fail(j.value("error", "magshell-keys failed"));
    KeyScan scan;
    try {
        for (const auto& p : j.value("private", json::array())) {
            LocalPrivateKey k;
            k.path = p.value("path", "");
            k.name = p.value("name", "");
            k.info.format = p.value("format", "");
            k.info.encrypted = p.value("encrypted", false);
            if (const std::string b = p.value("public", ""); !b.empty()) {
                const auto blob = base64DecodeStrict(b);
                if (!blob) return fail("magshell-keys sent a malformed public key for " + k.name);
                k.publicBlob = *blob;
            }
            k.info.publicBlob = k.publicBlob;
            k.comment = p.value("comment", "");
            scan.privateKeys.push_back(std::move(k));
        }
        for (const auto& p : j.value("public", json::array())) {
            PublicKeyFile f;
            f.path = p.value("path", "");
            f.name = p.value("name", "");
            for (const auto& line : p.value("keys", json::array()))
                if (auto k = parseAuthorizedKeyLine(line.get<std::string>())) f.keys.push_back(std::move(*k));
            scan.publicFiles.push_back(std::move(f));
        }
    } catch (const std::exception& e) {
        return fail(std::string("unreadable answer from magshell-keys: ") + e.what());
    }
    return scan;
}

std::string keysHelperPath() {
    if (const char* env = std::getenv("MAGSHELL_KEYS_HELPER"); env && *env) return env;
    const std::string name = executableName("magshell-keys");
    std::vector<fs::path> candidates;
    if (const std::string self = selfExecutablePath(); !self.empty()) {
        const fs::path dir = fs::path(self).parent_path();
        candidates.push_back(dir / name);
        candidates.push_back(dir.parent_path() / "libexec" / "magshell" / name);
    }
    candidates.push_back(fs::path(MAGSHELL_LIBEXECDIR) / "magshell" / name);
    std::error_code ec;
    for (const auto& c : candidates)
        if (fs::is_regular_file(c, ec)) return c.string();
    return {};
}

std::optional<KeyScan> runKeysHelper(const std::vector<std::string>& args, std::string* error) {
    const std::string helper = keysHelperPath();
    if (helper.empty()) {
        if (error) *error = "the magshell-keys helper is not installed";
        return std::nullopt;
    }
    std::vector<std::string> argv{helper};
    argv.insert(argv.end(), args.begin(), args.end());
    std::string runError;
    // A failing helper still prints {"error": ...}; captureCommand reports
    // non-zero exits as errors with the output attached, so read it from there.
    if (auto out = captureCommand(argv, std::chrono::seconds(10), &runError)) return keyScanFromJson(*out, error);
    const auto brace = runError.find('{');
    if (brace != std::string::npos) {
        std::string parseError;
        if (keyScanFromJson(runError.substr(brace), &parseError) || !parseError.empty()) {
            if (error) *error = parseError.empty() ? runError : parseError;
            return std::nullopt;
        }
    }
    if (error) *error = runError;
    return std::nullopt;
}

}  // namespace magshell
