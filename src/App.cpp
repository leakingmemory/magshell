// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include <cstdio>
#include <cstdlib>
#include <memory>

#include <wx/app.h>
#include <wx/cmdline.h>
#include <wx/msgdlg.h>
#include <wx/textdlg.h>

#include "Inventory.h"
#include "MainFrame.h"
#include "SshAgent.h"

namespace magshell {

class App : public wxApp {
public:
    bool OnInit() override {
        // Started by ssh-add as its SSH_ASKPASS: ask, print the answer, exit.
        if (const char* a = std::getenv("MAGSHELL_ASKPASS"); a && std::string(a) == "1") {
            askpass_ = true;
            askpassResult_ = askpass();
            return true;
        }
        if (!wxApp::OnInit()) return false;
        // $MAGSHELL_SSH_AGENT overrides the agent program (for testing).
        const char* program = std::getenv("MAGSHELL_SSH_AGENT");
        auto agent = std::make_unique<AgentSession>(program && *program ? program : "ssh-agent");
        // A private agent asks through magshell when a security key needs a touch or PIN.
        agent->setAgentEnvironment(askpassEnvironment());
        // Hardware keys (YubiKey) can't sign concurrently: queue signing requests.
        agent->setSerializeSigning(true);
        const std::string agentNote = agent->ensure();
        auto* frame = new MainFrame(inventoryPath_, std::move(agent));
        frame->Show();
        frame->appendLog("ssh-agent", wxString::FromUTF8(agentNote));
        return true;
    }

    int OnRun() override { return askpass_ ? askpassResult_ : wxApp::OnRun(); }

    void OnInitCmdLine(wxCmdLineParser& parser) override {
        wxApp::OnInitCmdLine(parser);
        parser.AddParam("inventory", wxCMD_LINE_VAL_STRING, wxCMD_LINE_PARAM_OPTIONAL);
    }

    bool OnCmdLineParsed(wxCmdLineParser& parser) override {
        if (!wxApp::OnCmdLineParsed(parser)) return false;
        inventoryPath_ = parser.GetParamCount() > 0
                             ? std::filesystem::path(parser.GetParam(0).utf8_string())
                             : defaultInventoryPath();
        return true;
    }

private:
    // SSH_ASKPASS protocol: the prompt is argv[1]; print the answer and exit 0,
    // or exit 1 if cancelled. SSH_ASKPASS_PROMPT=confirm asks yes/no instead.
    int askpass() {
        const wxString prompt = argc > 1 ? wxString(argv[1]) : wxString("Passphrase:");
        const char* kind = std::getenv("SSH_ASKPASS_PROMPT");
        const std::string k = kind ? kind : "";
        if (k == "confirm")
            return wxMessageBox(prompt, "magshell", wxYES_NO | wxICON_QUESTION) == wxYES ? 0 : 1;
        if (k == "none") {
            // A notice that ssh closes itself, e.g. while a security key waits for a touch.
            wxString text = prompt;
            if (prompt.StartsWith("Confirm user presence")) text += "\n\nTouch your security key to continue.";
            wxMessageBox(text, "magshell", wxOK | wxICON_INFORMATION);
            return 0;
        }
        wxPasswordEntryDialog dlg(nullptr, prompt, "magshell");
        if (dlg.ShowModal() != wxID_OK) return 1;
        const std::string answer = dlg.GetValue().utf8_string();
        std::fwrite(answer.data(), 1, answer.size(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
        return 0;
    }

    std::filesystem::path inventoryPath_;
    bool askpass_ = false;
    int askpassResult_ = 1;
};

}  // namespace magshell

wxIMPLEMENT_APP(magshell::App);
