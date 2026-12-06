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
        const wxString agentNote = ensureAgent();
        auto* frame = new MainFrame(inventoryPath_);
        frame->Show();
        frame->appendLog("ssh-agent", agentNote);
        return true;
    }

    int OnRun() override { return askpass_ ? askpassResult_ : wxApp::OnRun(); }

    int OnExit() override {
        agent_.reset();  // stops our agent, if we started one
        return wxApp::OnExit();
    }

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
    // Uses the session's agent if it answers; otherwise starts one for as
    // long as magshell runs, so ssh (and ssh-add) find it through the
    // environment. $MAGSHELL_SSH_AGENT overrides the program (for testing).
    wxString ensureAgent() {
        const char* sock = std::getenv("SSH_AUTH_SOCK");
        const AgentStatus st = probeAgent(sock ? sock : "");
        if (st.reachable)
            return wxString::Format("using the session's agent (%d %s)", st.keys, st.keys == 1 ? "key" : "keys");

        const char* program = std::getenv("MAGSHELL_SSH_AGENT");
        auto agent = std::make_unique<SshAgentProcess>();
        std::string error;
        if (!agent->start(program && *program ? program : "ssh-agent", agentBaseDir(), &error))
            return "no agent is running (" + wxString::FromUTF8(st.error) + ") and starting one failed: " +
                   wxString::FromUTF8(error);
        setenv("SSH_AUTH_SOCK", agent->socketPath().c_str(), 1);
        setenv("SSH_AGENT_PID", std::to_string(agent->pid()).c_str(), 1);
        agent_ = std::move(agent);
        return "no agent was running (" + wxString::FromUTF8(st.error) + ")\n" +
               "started one for as long as magshell runs; add keys with Keys > Add Keys to Agent";
    }

    // SSH_ASKPASS protocol: the prompt is argv[1]; print the answer and exit 0,
    // or exit 1 if cancelled. SSH_ASKPASS_PROMPT=confirm asks yes/no instead.
    int askpass() {
        const wxString prompt = argc > 1 ? wxString(argv[1]) : wxString("Passphrase:");
        const char* kind = std::getenv("SSH_ASKPASS_PROMPT");
        const std::string k = kind ? kind : "";
        if (k == "confirm")
            return wxMessageBox(prompt, "magshell", wxYES_NO | wxICON_QUESTION) == wxYES ? 0 : 1;
        if (k == "none") {
            wxMessageBox(prompt, "magshell", wxOK | wxICON_INFORMATION);
            return 0;
        }
        wxPasswordEntryDialog dlg(nullptr, prompt, "magshell: ssh-add");
        if (dlg.ShowModal() != wxID_OK) return 1;
        const std::string answer = dlg.GetValue().utf8_string();
        std::fwrite(answer.data(), 1, answer.size(), stdout);
        std::fputc('\n', stdout);
        std::fflush(stdout);
        return 0;
    }

    std::filesystem::path inventoryPath_;
    std::unique_ptr<SshAgentProcess> agent_;
    bool askpass_ = false;
    int askpassResult_ = 1;
};

}  // namespace magshell

wxIMPLEMENT_APP(magshell::App);
