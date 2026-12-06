// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "BrickCopyDialog.h"

#include <algorithm>

#include <wx/button.h>
#include <wx/choice.h>
#include <wx/gauge.h>
#include <wx/msgdlg.h>
#include <wx/sizer.h>
#include <wx/stattext.h>
#include <wx/app.h>
#include <wx/textctrl.h>

#include "Connection.h"
#include "Storage.h"

using nlohmann::json;

namespace magshell {

namespace {

wxString u(const std::string& s) { return wxString::FromUTF8(s); }

constexpr std::size_t kChunk = 512 * 1024;
constexpr std::size_t kQueued = 4;  // chunks read ahead of the writer

std::uint64_t decodedSize(const std::string& b64) {
    std::uint64_t n = b64.size() / 4 * 3;
    if (!b64.empty() && b64.back() == '=') --n;
    if (b64.size() > 1 && b64[b64.size() - 2] == '=') --n;
    return n;
}

std::string error(const json& reply) {
    std::string e = reply.value("error", "request failed");
    for (const char* prefix : {"ValueError: ", "KeyError: ", "OSError: ", "FileExistsError: ", "PermissionError: "})
        if (e.rfind(prefix, 0) == 0) e.erase(0, std::char_traits<char>::length(prefix));
    if (e.find("unknown op") != std::string::npos) e = "the host's agent is older than this magshell: reconnect it";
    return e;
}

}  // namespace

std::string suggestedCopyName(const std::string& entry, const std::string& server) {
    std::string path = entry;
    while (!path.empty() && path.front() == '/') path.erase(0, 1);
    while (!path.empty() && path.back() == '/') path.pop_back();
    const std::string host = server.substr(0, server.find_first_of(".:"));
    return path + ".from-" + host;
}

BrickCopySetupDialog::BrickCopySetupDialog(wxWindow* parent, BrickCopyPlan plan, const std::vector<ClientMount>& mounts)
    : wxDialog(parent, wxID_ANY, "Copy a Brick's Copy into the Volume"), plan_(std::move(plan)), mounts_(mounts) {
    std::string what = plan_.sourceName + plan_.entry;
    if (plan_.expectedFiles || plan_.expectedBytes)
        what += "\n(" + std::to_string(plan_.expectedFiles) + " files, " + formatBytes(plan_.expectedBytes) + ")";
    auto* intro = new wxStaticText(this, wxID_ANY,
                                   u("Copies this brick's version, read straight from the brick:\n\n" + what +
                                     "\n\ninto the volume through a client's mount, under a new name. Gluster's "
                                     "own attributes stay behind, so it becomes an ordinary new entry; nothing "
                                     "that exists is overwritten. Swap it into place yourself afterwards."));
    mount_ = new wxChoice(this, wxID_ANY);
    for (const auto& m : mounts_) mount_->Append(u(m.host + ":" + m.target));
    if (!mounts_.empty()) mount_->SetSelection(0);
    name_ = new wxTextCtrl(this, wxID_ANY, u(plan_.name.empty() ? suggestedCopyName(plan_.entry, plan_.sourceName)
                                                                 : plan_.name));
    name_->SetMinSize(FromDIP(wxSize(360, -1)));

    auto* grid = new wxFlexGridSizer(2, FromDIP(8), FromDIP(8));
    grid->AddGrowableCol(1);
    grid->Add(new wxStaticText(this, wxID_ANY, "Into the &mount:"), 0, wxALIGN_CENTER_VERTICAL);
    grid->Add(mount_, 1, wxEXPAND);
    grid->Add(new wxStaticText(this, wxID_ANY, "As the &new name:"), 0, wxALIGN_CENTER_VERTICAL);
    grid->Add(name_, 1, wxEXPAND);

    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(intro, 0, wxEXPAND | wxALL, 12);
    sizer->Add(grid, 0, wxEXPAND | wxLEFT | wxRIGHT, 12);
    auto* buttons = CreateStdDialogButtonSizer(wxOK | wxCANCEL);
    if (auto* ok = FindWindow(wxID_OK)) ok->SetLabel("&Copy");
    sizer->Add(buttons, 0, wxEXPAND | wxALL, 12);
    SetSizerAndFit(sizer);
    intro->Wrap(GetClientSize().x - FromDIP(24));
    Fit();
    CentreOnParent();

    auto validate = [this] {
        const std::string n = name_->GetValue().Trim().Trim(false).utf8_string();
        bool ok = mount_->GetSelection() != wxNOT_FOUND && !n.empty() && n != "." && n.find("..") == std::string::npos;
        if (auto* b = FindWindow(wxID_OK)) b->Enable(ok);
    };
    name_->Bind(wxEVT_TEXT, [validate](wxCommandEvent&) { validate(); });
    mount_->Bind(wxEVT_CHOICE, [validate](wxCommandEvent&) { validate(); });
    validate();
}

BrickCopyPlan BrickCopySetupDialog::plan() const {
    BrickCopyPlan p = plan_;
    if (const int i = mount_->GetSelection(); i != wxNOT_FOUND) {
        p.destHost = mounts_[static_cast<std::size_t>(i)].host;
        p.mount = mounts_[static_cast<std::size_t>(i)].target;
    }
    p.name = name_->GetValue().Trim().Trim(false).utf8_string();
    while (!p.name.empty() && p.name.front() == '/') p.name.erase(0, 1);
    return p;
}

BrickCopyDialog::BrickCopyDialog(wxWindow* parent, BrickCopyPlan plan,
                                 std::function<Connection*(const std::string&)> connection)
    : wxDialog(parent, wxID_ANY, u("Copying " + plan.entry), wxDefaultPosition, wxDefaultSize,
               wxDEFAULT_DIALOG_STYLE | wxRESIZE_BORDER),
      plan_(std::move(plan)), connection_(std::move(connection)), alive_(std::make_shared<BrickCopyDialog*>(this)) {
    what_ = new wxStaticText(this, wxID_ANY,
                             u("From " + plan_.sourceName + plan_.entry + " (on " + plan_.sourceHost + ")\nto " +
                               plan_.destHost + ":" + plan_.mount + "/" + plan_.name));
    gauge_ = new wxGauge(this, wxID_ANY, 1000, wxDefaultPosition, FromDIP(wxSize(520, -1)));
    progress_ = new wxStaticText(this, wxID_ANY, "starting...");
    button_ = new wxButton(this, wxID_CANCEL, "Cancel");
    auto* sizer = new wxBoxSizer(wxVERTICAL);
    sizer->Add(what_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(gauge_, 0, wxEXPAND | wxLEFT | wxRIGHT, 12);
    sizer->Add(progress_, 0, wxEXPAND | wxALL, 12);
    sizer->Add(button_, 0, wxALIGN_RIGHT | wxLEFT | wxRIGHT | wxBOTTOM, 12);
    SetSizerAndFit(sizer);
    CentreOnParent();
    button_->Bind(wxEVT_BUTTON, [this](wxCommandEvent&) {
        if (over_) Destroy();
        else cancel();
    });
    Bind(wxEVT_CLOSE_WINDOW, [this](wxCloseEvent& e) {
        if (!over_ && e.CanVeto()) {
            cancel();
            e.Veto();
            return;
        }
        Destroy();
    });
}

void BrickCopyDialog::request(const std::string& host, json req, std::function<void(const json&)> onResult) {
    Connection* conn = connection_(host);
    // Replies come on the connection's thread; everything happens on the GUI
    // thread, and only while this window is still there.
    std::weak_ptr<BrickCopyDialog*> alive = alive_;
    const bool sent = conn && conn->request(std::move(req), [alive, onResult](const json& reply) {
        wxTheApp->CallAfter([alive, onResult, reply] {
            const auto self = alive.lock();
            if (!self) return;
            try {
                onResult(reply);
            } catch (const std::exception& e) {
                // A reply of an unexpected shape: stop the copy, don't take the program down.
                (*self)->fail(std::string("unexpected reply: ") + e.what());
            }
        });
    });
    if (!sent) fail(host + " is no longer connected");
}

void BrickCopyDialog::start() {
    started_ = std::chrono::steady_clock::now();
    request(plan_.sourceHost, {{"op", "brick_read_open"}, {"volume", plan_.volume}, {"brick", plan_.brick},
                               {"path", plan_.entry}},
            [this](const json& r) {
                if (over_) return;
                if (!r.value("ok", false)) return fail("reading the brick: " + error(r));
                const json res = r.value("result", json::object());
                readStream_ = res.value("stream", "");
                type_ = res.value("type", "");
                mode_ = res.value("mode", "");
                request(plan_.destHost, {{"op", "mount_write_open"}, {"mount", plan_.mount}, {"name", plan_.name},
                                         {"type", type_}, {"mode", mode_}},
                        [this](const json& w) {
                            if (over_) return;
                            if (!w.value("ok", false)) return fail("writing into the mount: " + error(w));
                            const json res = w.value("result", json::object());
                            writeStream_ = res.value("stream", "");
                            destPath_ = res.value("path", "");
                            pump();
                        });
            });
    updateProgress();
}

void BrickCopyDialog::pump() {
    if (over_) return;
    // Read ahead while the last chunk is being written: one request of each in flight.
    if (!reading_ && !eof_ && chunks_.size() < kQueued) {
        reading_ = true;
        request(plan_.sourceHost, {{"op", "stream_read"}, {"stream", readStream_}, {"size", kChunk}},
                [this](const json& r) {
                    reading_ = false;
                    if (over_) return;
                    if (!r.value("ok", false)) return fail("reading the brick: " + error(r));
                    const json res = r.value("result", json::object());
                    if (res.value("eof", false)) {
                        eof_ = true;
                        if (res.contains("error")) return fail(res.value("error", ""));
                    } else {
                        std::string data = res.value("data", "");
                        read_ += decodedSize(data);
                        chunks_.push_back(std::move(data));
                    }
                    pump();
                });
    }
    if (!writing_ && !chunks_.empty()) {
        writing_ = true;
        std::string data = std::move(chunks_.front());
        chunks_.pop_front();
        const std::uint64_t size = decodedSize(data);
        request(plan_.destHost, {{"op", "stream_write"}, {"stream", writeStream_}, {"data", std::move(data)}},
                [this, size](const json& w) {
                    writing_ = false;
                    if (over_) return;
                    if (!w.value("ok", false)) return fail("writing into the mount: " + error(w));
                    written_ += size;
                    updateProgress();
                    pump();
                });
    }
    if (eof_ && chunks_.empty() && !writing_ && !closing_) {
        closing_ = true;
        request(plan_.destHost, {{"op", "stream_close"}, {"stream", writeStream_}, {"write", true}},
                [this](const json& c) {
                    if (over_) return;
                    if (!c.value("ok", false)) return fail("finishing in the mount: " + error(c));
                    finish(c.value("result", json::object()));
                });
    }
}

void BrickCopyDialog::updateProgress() {
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
    std::string text = formatBytes(written_) + " copied";
    if (plan_.expectedBytes) {
        text += " of about " + formatBytes(plan_.expectedBytes);
        // tar adds headers, so stop short of full until it is done.
        gauge_->SetValue(static_cast<int>(std::min(990.0, 1000.0 * static_cast<double>(written_) /
                                                              static_cast<double>(plan_.expectedBytes))));
    } else {
        gauge_->Pulse();
    }
    if (secs > 1) text += ", " + formatBytes(static_cast<std::uint64_t>(static_cast<double>(written_) / secs)) + "/s";
    progress_->SetLabel(u(text));
}

void BrickCopyDialog::fail(const std::string& what) {
    if (over_) return;
    over_ = true;
    // Stop both ends; what was written stays, for the user to look at or remove.
    if (!readStream_.empty())
        if (Connection* c = connection_(plan_.sourceHost))
            c->request({{"op", "stream_abort"}, {"stream", readStream_}}, [](const json&) {});
    if (!writeStream_.empty())
        if (Connection* c = connection_(plan_.destHost))
            c->request({{"op", "stream_abort"}, {"stream", writeStream_}}, [](const json&) {});
    std::string text = "✗ " + what;
    if (!destPath_.empty()) text += "\nWhat was written so far is left in " + plan_.destHost + ":" + destPath_ + ".";
    progress_->SetLabel(u(text));
    progress_->SetForegroundColour(wxColour(205, 40, 40));
    button_->SetLabel("Close");
    Layout();
    Fit();
}

void BrickCopyDialog::cancel() {
    if (over_) return;
    fail("cancelled");
}

void BrickCopyDialog::finish(const json& closed) {
    over_ = true;
    gauge_->SetValue(1000);
    const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - started_).count();
    std::string text = "Done: " + formatBytes(written_) + " in " + std::to_string(static_cast<int>(secs + 0.5)) +
                       " s, now " + plan_.destHost + ":" + destPath_ + ".\nLook it over, then swap it into place.";
    for (const auto& w : closed.value("warnings", json::array())) text += "\ntar: " + w.get<std::string>();
    progress_->SetLabel(u(text));
    button_->SetLabel("Close");
    Layout();
    Fit();
}

}  // namespace magshell
