// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#pragma once

#include <deque>
#include <functional>
#include <string>
#include <vector>

#include <wx/font.h>
#include <wx/window.h>

#include <vterm.h>

namespace magshell {

// A terminal emulator widget: libvterm keeps the screen state, this class
// draws it and turns keyboard/mouse input into bytes for the program.
class TerminalView : public wxWindow {
public:
    explicit TerminalView(wxWindow* parent);
    ~TerminalView() override;

    // Output from the program running in the terminal.
    void feed(const std::string& bytes);
    // Once the program has exited, keystrokes are ignored and the cursor hidden.
    void setInputEnabled(bool enabled);

    int rows() const { return rows_; }
    int cols() const { return cols_; }

    std::function<void(const std::string& bytes)> onInput;  // keyboard/paste -> program
    std::function<void(int rows, int cols)> onResize;
    std::function<void(const wxString& title)> onTitle;     // OSC 0/2 window title
    // Offered every key press first; return true to consume it (application shortcuts,
    // which GTK menu accelerators don't deliver while this widget has focus).
    std::function<bool(const wxKeyEvent& event)> onShortcut;

private:
    static int cbDamage(VTermRect rect, void* user);
    static int cbMoveRect(VTermRect dest, VTermRect src, void* user);
    static int cbMoveCursor(VTermPos pos, VTermPos oldpos, int visible, void* user);
    static int cbSetTermProp(VTermProp prop, VTermValue* val, void* user);
    static int cbBell(void* user);
    static int cbPushLine(int cols, const VTermScreenCell* cells, void* user);
    static int cbPopLine(int cols, VTermScreenCell* cells, void* user);
    static void cbOutput(const char* s, size_t len, void* user);

    void onPaint(wxPaintEvent&);
    void onSize(wxSizeEvent&);
    void onKeyDown(wxKeyEvent& event);
    void onChar(wxKeyEvent& event);
    void onMouseWheel(wxMouseEvent& event);
    void onLeftDown(wxMouseEvent& event);
    void onLeftUp(wxMouseEvent& event);
    void onMotion(wxMouseEvent& event);
    void onMiddleDown(wxMouseEvent& event);
    void onContextMenu(wxContextMenuEvent& event);
    void onScroll(wxScrollWinEvent& event);
    void onCaptureLost(wxMouseCaptureLostEvent& event);

    void updateMetrics();
    void updateTerminalSize();
    void updateScrollbar();
    void scrollTo(int offset);  // lines scrolled back from the live screen
    void flushDamage();

    // Absolute line numbers: 0..rows-1 is the live screen, negative is scrollback.
    VTermScreenCell cellAt(int line, int col) const;
    wxPoint cellFromPixel(const wxPoint& pt) const;  // x = col, y = absolute line
    bool isSelected(int line, int col) const;
    wxString selectedText() const;
    void copySelection(bool primary);
    void paste(bool primary);
    void sendText(const std::string& utf8);
    wxColour toColour(VTermColor color, bool foreground) const;

    VTerm* vt_ = nullptr;
    VTermScreen* screen_ = nullptr;
    int rows_ = 24;
    int cols_ = 80;
    int cellW_ = 8;
    int cellH_ = 16;
    int scrollOffset_ = 0;
    std::deque<std::vector<VTermScreenCell>> scrollback_;
    VTermPos cursor_{0, 0};
    bool cursorVisible_ = true;
    bool altScreen_ = false;
    bool inputEnabled_ = true;
    bool dirty_ = false;
    std::string title_;

    bool selecting_ = false;
    bool hasSelection_ = false;
    wxPoint selAnchor_, selEnd_;

    wxFont font_, boldFont_;
    wxColour defaultFg_, defaultBg_;
};

}  // namespace magshell
