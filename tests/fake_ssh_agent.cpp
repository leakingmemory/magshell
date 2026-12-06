// Stand-in for `ssh-agent -D -a SOCKET` in ssh_agent_test: answers
// SSH_AGENTC_REQUEST_IDENTITIES with FAKE_AGENT_KEYS (default 0) identities
// (no key data; the test only counts), accepts added identities by counting
// them, and removes its socket on SIGTERM.
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static const char* g_socket = nullptr;

static void onTerm(int) {
    if (g_socket) unlink(g_socket);
    _exit(0);
}

static bool readAll(int fd, unsigned char* buf, std::size_t n) {
    for (std::size_t got = 0; got < n;) {
        const ssize_t k = read(fd, buf + got, n - got);
        if (k <= 0) return false;
        got += static_cast<std::size_t>(k);
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc != 4 || std::strcmp(argv[1], "-D") || std::strcmp(argv[2], "-a")) return 2;
    g_socket = argv[3];
    std::signal(SIGTERM, onTerm);
    int keys = std::getenv("FAKE_AGENT_KEYS") ? std::atoi(std::getenv("FAKE_AGENT_KEYS")) : 0;

    const int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, g_socket, sizeof addr.sun_path - 1);
    if (bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) != 0 || listen(fd, 8) != 0) return 1;
    for (;;) {
        const int c = accept(fd, nullptr, nullptr);
        if (c < 0) continue;
        unsigned char header[5];
        while (readAll(c, header, 5)) {
            const std::uint32_t len = (header[0] << 24) | (header[1] << 16) | (header[2] << 8) | header[3];
            std::string rest(len > 1 ? len - 1 : 0, '\0');
            if (!rest.empty() && !readAll(c, reinterpret_cast<unsigned char*>(rest.data()), rest.size())) break;
            if (header[4] == 11) {
                const unsigned char answer[] = {0, 0, 0, 5, 12, 0, 0, 0, static_cast<unsigned char>(keys)};
                if (write(c, answer, sizeof answer) < 0) break;
            } else if (header[4] == 17 || header[4] == 25) {  // SSH_AGENTC_ADD_IDENTITY (constrained)
                ++keys;
                const unsigned char success[] = {0, 0, 0, 1, 6};
                if (write(c, success, sizeof success) < 0) break;
            } else {
                const unsigned char failure[] = {0, 0, 0, 1, 5};
                if (write(c, failure, sizeof failure) < 0) break;
            }
        }
        close(c);
    }
}
