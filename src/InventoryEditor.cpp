#include "InventoryEditor.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace magshell {

namespace {

std::string trim(const std::string& s) {
    const auto b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    const auto e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// The text as lines (without their line ends) plus the line end to use.
struct Lines {
    std::vector<std::string> lines;
    std::string eol = "\n";

    explicit Lines(const std::string& text) {
        if (text.find("\r\n") != std::string::npos) eol = "\r\n";
        std::string cur;
        for (const char c : text) {
            if (c == '\n') {
                if (!cur.empty() && cur.back() == '\r') cur.pop_back();
                lines.push_back(std::move(cur));
                cur.clear();
            } else {
                cur += c;
            }
        }
        if (!cur.empty()) lines.push_back(std::move(cur));
    }

    std::string join() const {
        std::string out;
        for (const auto& l : lines) out += l + eol;
        return out;
    }
};

struct Section {
    std::string group;  // "" for the lines before the first header
    std::string kind;   // "", "children" or "vars"
    int header = -1;    // index of the header line; -1 for the implicit top section
    int end = 0;        // index of the next header (or the line count)
};

std::vector<Section> sections(const Lines& l) {
    std::vector<Section> out;
    out.push_back({"", "", -1, 0});
    for (int i = 0; i < static_cast<int>(l.lines.size()); ++i) {
        const std::string t = trim(l.lines[static_cast<std::size_t>(i)]);
        if (t.size() < 2 || t.front() != '[' || t.back() != ']') continue;
        out.back().end = i;
        std::string header = trim(t.substr(1, t.size() - 2));
        std::string kind;
        if (const auto colon = header.rfind(':'); colon != std::string::npos) {
            const std::string k = header.substr(colon + 1);
            if (k == "children" || k == "vars") {
                kind = k;
                header.resize(colon);
            }
        }
        out.push_back({header, kind, i, 0});
    }
    out.back().end = static_cast<int>(l.lines.size());
    return out;
}

bool isContent(const std::string& line) {
    const std::string t = trim(line);
    return !t.empty() && t[0] != '#' && t[0] != ';';
}

// Where a new line goes in a section: after its last entry, so comments and
// blank lines that lead into the next section stay with it.
int insertionPoint(const Lines& l, const Section& s) {
    for (int i = s.end - 1; i > s.header; --i)
        if (isContent(l.lines[static_cast<std::size_t>(i)])) return i + 1;
    return s.header + 1;
}

// Appends "[header]" and `entries` at the end, separated by a blank line.
void appendSection(Lines& l, const std::string& header, const std::vector<std::string>& entries) {
    if (!l.lines.empty() && !trim(l.lines.back()).empty()) l.lines.emplace_back();
    l.lines.push_back("[" + header + "]");
    for (const auto& e : entries) l.lines.push_back(e);
}

bool needsQuotes(const std::string& v) {
    if (v.empty()) return true;
    for (const char c : v)
        if (std::isspace(static_cast<unsigned char>(c)) || c == '"' || c == '\'' || c == '#' || c == '\\')
            return true;
    return false;
}

std::string quote(const std::string& v) {
    if (!needsQuotes(v)) return v;
    // splitArgs (like Ansible's shlex) takes backslash escapes inside quotes.
    std::string out = "\"";
    for (const char c : v) {
        if (c == '"' || c == '\\') out += '\\';
        out += c;
    }
    return out + "\"";
}

}  // namespace

bool InventoryEditor::isValidGroupName(const std::string& name) {
    // Ansible's rule: letters, digits and underscores, not starting with a digit.
    if (name.empty() || std::isdigit(static_cast<unsigned char>(name[0]))) return false;
    return std::all_of(name.begin(), name.end(), [](char c) {
        return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
    });
}

std::string InventoryEditor::checkHostName(const std::string& name) {
    if (name.empty()) return "the host name is empty";
    for (const char c : name) {
        if (std::isspace(static_cast<unsigned char>(c)) || std::iscntrl(static_cast<unsigned char>(c)))
            return "host names can't contain spaces";
        if (c == '#' || c == ';' || c == '=' || c == '"' || c == '\'' || c == ',' || c == '\\')
            return std::string("host names can't contain '") + c + "'";
    }
    if (name[0] == '[' || name[0] == '-') return std::string("host names can't start with '") + name[0] + "'";
    return {};
}

std::string InventoryEditor::hostLine(const std::string& name, const VarMap& vars) {
    std::string line = name;
    for (const auto& [k, v] : vars) line += " " + k + "=" + quote(v);
    return line;
}

bool InventoryEditor::load(const fs::path& path) {
    files_.clear();
    yamlFiles_.clear();
    warnings_.clear();
    root_ = path;

    std::error_code ec;
    std::vector<fs::path> paths;
    if (fs::is_directory(path, ec)) {
        for (const auto& entry : fs::directory_iterator(path, ec)) {
            if (!entry.is_regular_file(ec) || isIgnoredInventoryFile(entry.path())) continue;
            paths.push_back(entry.path());
        }
        std::sort(paths.begin(), paths.end());
    } else if (fs::exists(path, ec)) {
        paths.push_back(path);
    } else {
        warnings_.push_back(path.string() + ": no such file or directory");
        return false;
    }

    for (const auto& p : paths) {
        const std::string ext = p.extension().string();
        if (ext == ".yml" || ext == ".yaml" || ext == ".json") {
            yamlFiles_.push_back(p);
            warnings_.push_back(p.string() + ": YAML/JSON inventories are not supported yet");
            continue;
        }
        std::ifstream in(p, std::ios::binary);
        if (!in) {
            warnings_.push_back(p.string() + ": cannot open file");
            continue;
        }
        std::stringstream buf;
        buf << in.rdbuf();
        files_.push_back({p, buf.str(), buf.str(), true});
    }
    return !files_.empty();
}

void InventoryEditor::loadText(const fs::path& path, std::string text) {
    files_.clear();
    yamlFiles_.clear();
    warnings_.clear();
    root_ = path;
    files_.push_back({path, text, text, false});  // not on disk yet
}

Inventory InventoryEditor::inventory() const {
    Inventory inv;
    for (const auto& f : files_) inv.parseIni(f.text, f.path.string());
    return inv;
}

InventoryEditor::File* InventoryEditor::fileWithSection(const std::string& group, bool hostsOnly) {
    for (auto it = files_.rbegin(); it != files_.rend(); ++it) {
        const Lines l(it->text);
        for (const auto& s : sections(l))
            if (s.header >= 0 && s.group == group && (!hostsOnly || s.kind.empty())) return &*it;
    }
    return nullptr;
}

InventoryEditor::File* InventoryEditor::defaultFile() {
    if (!files_.empty()) return &files_.front();
    std::error_code ec;
    if (!fs::is_directory(root_, ec)) return nullptr;
    // An empty inventory directory: start a "hosts" file in it.
    files_.push_back({root_ / "hosts", "", "", false});
    return &files_.back();
}

std::string InventoryEditor::addGroup(const std::string& name, const std::string& parent) {
    if (!isValidGroupName(name))
        return "group names may only contain letters, digits and underscores, and can't start with a digit";
    const Inventory inv = inventory();
    if (name == "all" || name == "ungrouped" || inv.group(name)) return "there already is a group called " + name;

    const bool topLevel = parent.empty() || parent == "all";
    if (!topLevel) {
        if (parent == "ungrouped") return "the ungrouped group can't have child groups";
        if (!inv.group(parent)) return "there is no group called " + parent;
        // Into an existing [parent:children] section, the last one if several.
        for (auto it = files_.rbegin(); it != files_.rend(); ++it) {
            Lines l(it->text);
            const auto secs = sections(l);
            for (auto s = secs.rbegin(); s != secs.rend(); ++s) {
                if (s->header < 0 || s->group != parent || s->kind != "children") continue;
                l.lines.insert(l.lines.begin() + insertionPoint(l, *s), name);
                it->text = l.join();
                return {};
            }
        }
    }
    File* f = topLevel ? defaultFile() : fileWithSection(parent, false);
    if (!f) f = defaultFile();
    if (!f) return "no inventory file to add the group to";
    Lines l(f->text);
    if (topLevel) appendSection(l, name, {});
    else appendSection(l, parent + ":children", {name});
    f->text = l.join();
    return {};
}

std::string InventoryEditor::addHost(const std::string& name, const std::string& group, const VarMap& vars) {
    if (std::string err = checkHostName(name); !err.empty()) return err;
    for (const auto& [k, v] : vars) {
        if (k.empty() || !std::all_of(k.begin(), k.end(), [](char c) {
                return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
            }))
            return "variable names may only contain letters, digits and underscores";
        if (v.find('\n') != std::string::npos || v.find('\r') != std::string::npos)
            return "variable values must be on one line";
    }
    const std::string target = group.empty() || group == "all" ? "ungrouped" : group;
    const Inventory inv = inventory();
    const Group* g = inv.group(target);
    if (target != "ungrouped" && !g) return "there is no group called " + target;
    for (const auto& h : Inventory::expandHostPattern(name)) {
        if (g && std::find(g->hosts.begin(), g->hosts.end(), h) != g->hosts.end())
            return h + " is already in " + target;
        if (target == "ungrouped" && inv.hostVars(h)) return h + " is already in the inventory";
    }
    const std::string line = hostLine(name, vars);

    for (auto it = files_.rbegin(); it != files_.rend(); ++it) {
        Lines l(it->text);
        const auto secs = sections(l);
        for (auto s = secs.rbegin(); s != secs.rend(); ++s) {
            if (s->header < 0 || s->group != target || !s->kind.empty()) continue;
            l.lines.insert(l.lines.begin() + insertionPoint(l, *s), line);
            it->text = l.join();
            return {};
        }
    }
    if (target == "ungrouped") {
        // Hosts above the first header are ungrouped too; add to them if there are any.
        for (auto& f : files_) {
            Lines l(f.text);
            const Section top = sections(l).front();
            if (insertionPoint(l, top) > 0) {
                l.lines.insert(l.lines.begin() + insertionPoint(l, top), line);
                f.text = l.join();
                return {};
            }
        }
    }
    File* f = fileWithSection(target, false);
    if (!f) f = defaultFile();
    if (!f) return "no inventory file to add the host to";
    Lines l(f->text);
    appendSection(l, target, {line});
    f->text = l.join();
    return {};
}

bool InventoryEditor::modified() const {
    return std::any_of(files_.begin(), files_.end(), [](const File& f) { return f.text != f.disk; });
}

std::string InventoryEditor::save() {
    // First make sure nobody else changed the files we're about to replace.
    for (const auto& f : files_) {
        if (f.text == f.disk) continue;
        std::error_code ec;
        if (!f.exists) {
            if (fs::exists(f.path, ec)) return f.path.string() + " was created by someone else; reload first";
            continue;
        }
        std::ifstream in(f.path, std::ios::binary);
        if (!in) return f.path.string() + ": cannot read it to check for changes";
        std::stringstream buf;
        buf << in.rdbuf();
        if (buf.str() != f.disk)
            return f.path.string() + " was changed on disk since it was loaded; reload it and add again";
    }

    for (auto& f : files_) {
        if (f.text == f.disk) continue;
        // Replaced atomically: a temporary file beside it, renamed over it.
        const fs::path dir = f.path.has_parent_path() ? f.path.parent_path() : fs::path(".");
        std::string tmpl = (dir / ("." + f.path.filename().string() + ".magshell-XXXXXX")).string();
        const int fd = mkstemp(tmpl.data());
        if (fd < 0) return f.path.string() + ": " + std::strerror(errno);
        auto fail = [&](const std::string& what) {
            const std::string err = f.path.string() + ": " + what + ": " + std::strerror(errno);
            close(fd);
            unlink(tmpl.c_str());
            return err;
        };
        struct stat st {};
        mode_t mode = 0644;
        if (f.exists && stat(f.path.c_str(), &st) == 0) {
            mode = st.st_mode & 07777;
            if (fchown(fd, st.st_uid, st.st_gid) != 0 && errno != EPERM) return fail("chown");
        }
        if (fchmod(fd, mode) != 0) return fail("chmod");
        std::size_t done = 0;
        while (done < f.text.size()) {
            const ssize_t n = write(fd, f.text.data() + done, f.text.size() - done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) return fail("write");
            done += static_cast<std::size_t>(n);
        }
        if (fsync(fd) != 0) return fail("fsync");
        if (close(fd) != 0) {
            unlink(tmpl.c_str());
            return f.path.string() + ": close: " + std::strerror(errno);
        }
        if (rename(tmpl.c_str(), f.path.c_str()) != 0) {
            const std::string err = f.path.string() + ": rename: " + std::strerror(errno);
            unlink(tmpl.c_str());
            return err;
        }
        if (const int d = open(dir.c_str(), O_RDONLY | O_DIRECTORY); d >= 0) {
            fsync(d);
            close(d);
        }
        f.disk = f.text;
        f.exists = true;
    }
    return {};
}

}  // namespace magshell
