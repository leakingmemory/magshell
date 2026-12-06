// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// The magshell-keys helper and how magshell reads its answers.
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>

#include "KeyScan.h"
#include "SshAudit.h"

using namespace magshell;
namespace fs = std::filesystem;

static int failures = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            std::cerr << __FILE__ << ":" << __LINE__ << ": FAILED: " #cond "\n"; \
            ++failures;                                                          \
        }                                                                        \
    } while (0)

// A real passphrase-protected key (passphrase "fixture"), made for these tests.
static const char* kEncrypted =
    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
    "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAO\n"
    "UKYqyxpGTb5HWIOyKoCoAAAAEAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIDac\n"
    "UhONBII6cE4L+mtANx3NnnCUh0Vmny7rDXkCszikAAAAkM5Iayc1B/xhc1ajmTO9\n"
    "vh2GGLKV1eAvrQeTUoYC6J6g4NO6PyupXr1IqTD9DFQMNcmZT99ffAegEV8OYbmr\n"
    "M6PCZXsexdp1qQHhl5/GCdfvKAItZMMdiKAfNUqjkDDRfplU0mQV++KCYRGaM77s\n"
    "UpM0TgGWlkgSDIuZ0XTPaDuCREisGfixpX5lglkfvsmvFQ==\n"
    "-----END OPENSSH PRIVATE KEY-----\n";
static const char* kEncryptedPub =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDacUhONBII6cE4L+mtANx3NnnCUh0Vmny7rDXkCszik";
static const char* kOtherPub =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGRlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKD";

int main(int, char** argv0) {
    const fs::path here = fs::absolute(argv0[0]).parent_path();
    const fs::path d = here / "key-scan-test";
    fs::remove_all(d);
    fs::create_directories(d);
    auto put = [&](const std::string& name, const std::string& text) { std::ofstream(d / name) << text; };
    put("id_ed25519", kEncrypted);
    put("id_ed25519.pub", std::string(kEncryptedPub) + " me@laptop\n");
    put("old_rsa", "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n");
    put("known_hosts", "host ssh-ed25519 AAAA\n");
    put("config", "Host *\n");
    put("mismatch", kEncrypted);
    put("mismatch.pub", std::string(kOtherPub) + " other\n");
    put("two.pub", std::string(kOtherPub) + " a\n# comment\n" + kEncryptedPub + " b\n");
    put("broken.pub", "not a key\n");
    put("disguised.pub", kEncrypted);  // a private key named .pub is never passed on
    const auto pubMaterial = parseAuthorizedKeyLine(kEncryptedPub)->material;

    // Scanning a directory (the helper's work)
    {
        const KeyScan scan = scanKeyDirectory(d.string());
        CHECK(scan.privateKeys.size() == 3);
        if (scan.privateKeys.size() == 3) {
            CHECK(scan.privateKeys[0].name == "id_ed25519" && scan.privateKeys[0].comment == "me@laptop");
            CHECK(scan.privateKeys[0].info.encrypted && scan.privateKeys[0].publicBlob == pubMaterial);
            CHECK(scan.privateKeys[1].name == "mismatch" && scan.privateKeys[1].comment.empty());
            CHECK(scan.privateKeys[2].name == "old_rsa" && scan.privateKeys[2].publicBlob.empty());
        }
        // id_ed25519.pub, mismatch.pub, two.pub (broken.pub and disguised.pub left out)
        CHECK(scan.publicFiles.size() == 3);
        if (scan.publicFiles.size() == 3) {
            CHECK(scan.publicFiles[2].name == "two.pub" && scan.publicFiles[2].keys.size() == 2);
            CHECK(scan.publicFiles[2].keys[1].comment == "b");
        }
        CHECK(scanKeyDirectory((d / "missing").string()).privateKeys.empty());
    }
    // JSON both ways; no private key material in it
    {
        const KeyScan scan = scanKeyDirectory(d.string());
        const std::string json = keyScanToJson(scan);
        CHECK(json.find("kM5Iayc1") == std::string::npos);    // from the encrypted private part
        CHECK(json.find("PRIVATE KEY") == std::string::npos);
        std::string error;
        const auto back = keyScanFromJson(json, &error);
        CHECK(back && back->privateKeys.size() == 3 && back->publicFiles.size() == 3);
        CHECK(back && back->privateKeys[0].publicBlob == pubMaterial && back->privateKeys[0].info.encrypted);
        CHECK(back && back->privateKeys[0].info.format == "openssh" && back->privateKeys[2].info.format == "pem");
        CHECK(back && back->publicFiles[2].keys.size() == 2);

        CHECK(!keyScanFromJson(keyScanErrorJson("nope"), &error) && error == "nope");
        CHECK(!keyScanFromJson("garbage", &error) && !error.empty());
        CHECK(!keyScanFromJson(R"({"private":[{"name":"x","public":"*bad*"}]})", &error));
        CHECK(keyScanFromJson(R"({"private":[],"public":[]})", &error));
    }
    // Single files
    {
        std::string error;
        CHECK(inspectPrivateKeyFile((d / "id_ed25519").string(), &error));
        CHECK(!inspectPrivateKeyFile((d / "config").string(), &error) && error.find("not a private key") != std::string::npos);
        CHECK(readPublicKeyFile((d / "two.pub").string(), &error));
        CHECK(!readPublicKeyFile((d / "disguised.pub").string(), &error) && error.find("private key") != std::string::npos);
        CHECK(!readPublicKeyFile((d / "broken.pub").string(), &error) && error.find("no public keys") != std::string::npos);
        CHECK(!readPublicKeyFile((d / "absent.pub").string(), &error));
    }
    // The real helper, as magshell runs it
    {
        const std::string helper = (here / "magshell-keys").string();
        setenv("MAGSHELL_KEYS_HELPER", helper.c_str(), 1);
        CHECK(keysHelperPath() == helper);
        std::string error;
        auto scan = runKeysHelper({"--dir", d.string()}, &error);
        CHECK(scan && scan->privateKeys.size() == 3 && scan->publicFiles.size() == 3);
        if (!scan) std::cerr << "  " << error << "\n";

        scan = runKeysHelper({"--private-file", (d / "id_ed25519").string()}, &error);
        CHECK(scan && scan->privateKeys.size() == 1 && scan->privateKeys[0].comment == "me@laptop");
        scan = runKeysHelper({"--public-file", (d / "two.pub").string()}, &error);
        CHECK(scan && scan->publicFiles.size() == 1 && scan->publicFiles[0].keys.size() == 2);
        // Errors come back as messages
        CHECK(!runKeysHelper({"--public-file", (d / "disguised.pub").string()}, &error));
        CHECK(error.find("private key") != std::string::npos);
        CHECK(!runKeysHelper({"--private-file", (d / "config").string()}, &error));
        CHECK(error.find("not a private key") != std::string::npos);
        CHECK(!runKeysHelper({"--bogus"}, &error) && error.find("usage") != std::string::npos);

        // Default: $HOME/.ssh
        const char* oldHome = std::getenv("HOME");
        const std::string savedHome = oldHome ? oldHome : "";
        fs::create_directories(d / "home");
        fs::create_directory_symlink(d, d / "home" / ".ssh");
        setenv("HOME", (d / "home").c_str(), 1);
        scan = runKeysHelper({}, &error);
        CHECK(scan && scan->privateKeys.size() == 3);
        setenv("HOME", savedHome.c_str(), 1);

        // Missing helper
        setenv("MAGSHELL_KEYS_HELPER", (d / "no-such-helper").c_str(), 1);
        CHECK(!runKeysHelper({}, &error) && !error.empty());
        unsetenv("MAGSHELL_KEYS_HELPER");
    }

    fs::remove_all(d);
    if (failures == 0) std::cout << "all tests passed\n";
    return failures == 0 ? 0 : 1;
}
