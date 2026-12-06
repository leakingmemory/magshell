// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

// Stand-in for sudo and su (chosen by the name it is run as) for
// connection_test. Behaves like the real ones without a terminal: sudo -S
// prompts on stderr and retries, OpenPAM's su prompts on stdout and quits.
// The password is "s3cret"; FAKE_NOPASSWD=1 skips sudo's prompt (NOPASSWD).
// FAKE_OTP=CODE adds a PAM one-time-code prompt ("Verification code:") after
// the password, or before it with FAKE_OTP_FIRST=1, and sudo prints the
// "usual lecture" first, like a PAM stack with google-authenticator.
// FAKE_SU_HANG=TEXT makes su print TEXT and hang after the password;
// FAKE_SU_EOF=1 makes it read the password until end of input when it has no
// terminal, as FreeBSD's does.
// Runs the command as the current user. sudo drops SSH_CONNECTION like env_reset.
#include <cstdlib>
#include <cstring>
#include <string>

#include <termios.h>
#include <unistd.h>

namespace {

// Reads one line byte by byte, like the real tools: what follows on stdin
// belongs to the command.
bool readLine(std::string& line) {
    line.clear();
    char c;
    while (read(STDIN_FILENO, &c, 1) == 1) {
        if (c == '\n') return true;
        line += c;
    }
    return false;
}

void put(int fd, const std::string& s) {
    if (write(fd, s.data(), s.size()) < 0) std::exit(1);
}

}  // namespace

int main(int argc, char** argv) {
    const char* slash = std::strrchr(argv[0], '/');
    const std::string name = slash ? slash + 1 : argv[0];
    std::string line;

    if (name == "su") {  // su USER -c COMMAND
        if (argc != 4 || std::strcmp(argv[2], "-c") != 0) {
            put(2, "fake su: bad usage\n");
            return 2;
        }
        const char* otp = std::getenv("FAKE_OTP");
        // FAKE_SU_NOASK: no password needed. Like FreeBSD's su: with a
        // terminal it reads a line with echo off (FAKE_SU_ECHO=1 leaves echo
        // on); without one, with FAKE_SU_EOF=1, it reads until end of input.
        if (std::getenv("FAKE_SU_NOASK")) {
            execl("/bin/sh", "sh", "-c", argv[3], static_cast<char*>(nullptr));
            return 127;
        }
        const bool tty = isatty(STDIN_FILENO);
        termios saved{};
        auto echoOff = [&] {
            if (!tty || std::getenv("FAKE_SU_ECHO")) return;
            tcgetattr(STDIN_FILENO, &saved);
            termios t = saved;
            t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
            tcsetattr(STDIN_FILENO, TCSANOW, &t);
        };
        auto echoBack = [&] {
            if (!tty || std::getenv("FAKE_SU_ECHO")) return;
            tcsetattr(STDIN_FILENO, TCSANOW, &saved);
            put(1, "\n");  // what su prints after a hidden answer
        };
        put(1, "Password:");
        echoOff();
        bool ok;
        if (!tty && std::getenv("FAKE_SU_EOF")) {
            std::string all;
            char c;
            while (read(STDIN_FILENO, &c, 1) == 1) all += c;
            ok = all.substr(0, all.find('\n')) == "s3cret";
        } else {
            ok = readLine(line) && line == "s3cret";
        }
        echoBack();
        if (otp) {
            put(1, "Verification code: ");
            ok = readLine(line) && line == otp && ok;
        }
        if (!ok) {
            put(2, "su: Sorry\n");
            return 1;
        }
        // FAKE_SU_HANG=TEXT: print TEXT without a newline and never start the command.
        if (const char* hang = std::getenv("FAKE_SU_HANG")) {
            put(1, hang);
            for (;;) pause();
        }
        execl("/bin/sh", "sh", "-c", argv[3], static_cast<char*>(nullptr));
        return 127;
    }

    // sudo -S [-p PROMPT] -u USER COMMAND...
    // Like sudo-rs, a -p prompt replaces every prompt, a one-time code's too.
    std::string prompt = "[sudo] password for tester: ";
    bool promptGiven = false;
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; ++i) {
        if (!std::strcmp(argv[i], "-p") && i + 1 < argc) prompt = argv[++i], promptGiven = true;
        else if (!std::strcmp(argv[i], "-u") && i + 1 < argc) ++i;
    }
    if (i >= argc) return 2;
    const char* nopasswd = std::getenv("FAKE_NOPASSWD");
    const char* otp = std::getenv("FAKE_OTP");
    const bool otpFirst = std::getenv("FAKE_OTP_FIRST") != nullptr;
    if (otp)
        put(2, "\nWe trust you have received the usual lecture from the local System\n"
               "Administrator. It usually boils down to these three things:\n\n"
               "    #1) Respect the privacy of others.\n"
               "    #2) Think before you type.\n"
               "    #3) With great power comes great responsibility.\n\n");
    auto askCode = [&] {
        put(2, promptGiven ? prompt : "Verification code: ");
        return readLine(line) && line == otp;
    };
    for (int tries = 0; !(nopasswd && !std::strcmp(nopasswd, "1")); ) {
        bool ok = true;
        if (otp && otpFirst) ok = askCode();
        put(2, prompt);
        if (!readLine(line)) return 1;
        ok = line == "s3cret" && ok;
        if (otp && !otpFirst) ok = askCode() && ok;  // PAM asks every module, even after a failure
        if (ok) break;
        put(2, "Sorry, try again.\n");
        if (++tries == 3) return 1;
    }
    unsetenv("SSH_CONNECTION");  // env_reset drops it, as real sudo does
    execvp(argv[i], argv + i);
    return 127;
}
