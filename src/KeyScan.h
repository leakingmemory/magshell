// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "AuthorizedKeys.h"
#include "SshAgent.h"

namespace magshell {

// Reading key files is done by a separate helper program, magshell-keys, so
// that magshell itself never needs read access to ~/.ssh (and a confinement
// profile such as AppArmor can deny it). The helper reports only public
// information: names, formats, whether a passphrase is needed, public keys
// and their comments. Private key material never leaves it.

struct PublicKeyFile {
    std::string path;
    std::string name;
    std::vector<AuthorizedKey> keys;  // the valid public key lines in it
};

struct KeyScan {
    std::vector<LocalPrivateKey> privateKeys;
    std::vector<PublicKeyFile> publicFiles;
};

// ---- helper side (magshell-keys)

// The private keys and *.pub files in `dir`, sorted by name.
KeyScan scanKeyDirectory(const std::string& dir);
// One private key file; nullopt (with `error`) if it isn't one.
std::optional<LocalPrivateKey> inspectPrivateKeyFile(const std::string& path, std::string* error);
// The public keys in one file; nullopt (with `error`) if it has none, or if it
// is a private key (which is never passed on).
std::optional<PublicKeyFile> readPublicKeyFile(const std::string& path, std::string* error);

std::string keyScanToJson(const KeyScan& scan);
std::string keyScanErrorJson(const std::string& error);

// ---- magshell side

std::optional<KeyScan> keyScanFromJson(const std::string& json, std::string* error);
// Where magshell-keys is: $MAGSHELL_KEYS_HELPER, next to magshell, in
// ../libexec/magshell beside it, or in the configured libexec directory.
// Empty if it can't be found.
std::string keysHelperPath();
// Runs the helper with `args` (none: scan ~/.ssh; --dir DIR; --private-file
// PATH; --public-file PATH) and parses what it reports.
std::optional<KeyScan> runKeysHelper(const std::vector<std::string>& args, std::string* error);

}  // namespace magshell
