#include <wx/app.h>
#include <wx/cmdline.h>

#include "Inventory.h"
#include "MainFrame.h"

namespace magshell {

class App : public wxApp {
public:
    bool OnInit() override {
        if (!wxApp::OnInit()) return false;
        auto* frame = new MainFrame(inventoryPath_);
        frame->Show();
        return true;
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
    std::filesystem::path inventoryPath_;
};

}  // namespace magshell

wxIMPLEMENT_APP(magshell::App);
