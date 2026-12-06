// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Jan-Espen Oversand <sigsegv@radiotube.org>

#include "TerminalView.h"

#include <algorithm>

#include <wx/clipbrd.h>
#include <wx/dcbuffer.h>
#include <wx/menu.h>
#include <wx/settings.h>
#include <wx/utils.h>

namespace magshell {

namespace {

constexpr std::size_t kMaxScrollback = 10000;

enum { ID_Copy = wxID_HIGHEST + 100, ID_Paste };

VTermScreenCell blankCell() {
    VTermScreenCell c{};
    c.width = 1;
    c.fg.type = VTERM_COLOR_DEFAULT_FG;
    c.bg.type = VTERM_COLOR_DEFAULT_BG;
    return c;
}

VTermModifier modifiers(const wxKeyEvent& e) {
    int m = VTERM_MOD_NONE;
    if (e.ShiftDown()) m |= VTERM_MOD_SHIFT;
    if (e.AltDown()) m |= VTERM_MOD_ALT;
    if (e.RawControlDown()) m |= VTERM_MOD_CTRL;
    return static_cast<VTermModifier>(m);
}

VTermKey mapKey(int code) {
    switch (code) {
    case WXK_RETURN: return VTERM_KEY_ENTER;
    case WXK_NUMPAD_ENTER: return VTERM_KEY_KP_ENTER;
    case WXK_TAB: return VTERM_KEY_TAB;
    case WXK_BACK: return VTERM_KEY_BACKSPACE;
    case WXK_ESCAPE: return VTERM_KEY_ESCAPE;
    case WXK_UP: case WXK_NUMPAD_UP: return VTERM_KEY_UP;
    case WXK_DOWN: case WXK_NUMPAD_DOWN: return VTERM_KEY_DOWN;
    case WXK_LEFT: case WXK_NUMPAD_LEFT: return VTERM_KEY_LEFT;
    case WXK_RIGHT: case WXK_NUMPAD_RIGHT: return VTERM_KEY_RIGHT;
    case WXK_INSERT: case WXK_NUMPAD_INSERT: return VTERM_KEY_INS;
    case WXK_DELETE: case WXK_NUMPAD_DELETE: return VTERM_KEY_DEL;
    case WXK_HOME: case WXK_NUMPAD_HOME: return VTERM_KEY_HOME;
    case WXK_END: case WXK_NUMPAD_END: return VTERM_KEY_END;
    case WXK_PAGEUP: case WXK_NUMPAD_PAGEUP: return VTERM_KEY_PAGEUP;
    case WXK_PAGEDOWN: case WXK_NUMPAD_PAGEDOWN: return VTERM_KEY_PAGEDOWN;
    default: break;
    }
    if (code >= WXK_F1 && code <= WXK_F24) return static_cast<VTermKey>(VTERM_KEY_FUNCTION(code - WXK_F1 + 1));
    return VTERM_KEY_NONE;
}

std::string toUtf8(uint32_t cp) {
    std::string s;
    if (cp < 0x80) {
        s += static_cast<char>(cp);
    } else if (cp < 0x800) {
        s += static_cast<char>(0xC0 | (cp >> 6));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    } else if (cp < 0x10000) {
        s += static_cast<char>(0xE0 | (cp >> 12));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    } else {
        s += static_cast<char>(0xF0 | (cp >> 18));
        s += static_cast<char>(0x80 | ((cp >> 12) & 0x3F));
        s += static_cast<char>(0x80 | ((cp >> 6) & 0x3F));
        s += static_cast<char>(0x80 | (cp & 0x3F));
    }
    return s;
}

}  // namespace

TerminalView::TerminalView(wxWindow* parent) {
    SetBackgroundStyle(wxBG_STYLE_PAINT);
    Create(parent, wxID_ANY, wxDefaultPosition, wxDefaultSize,
           wxWANTS_CHARS | wxVSCROLL | wxALWAYS_SHOW_SB | wxFULL_REPAINT_ON_RESIZE);

    defaultFg_ = wxColour(0xD0, 0xD0, 0xD0);
    defaultBg_ = wxColour(0x1E, 0x1E, 0x1E);
    SetBackgroundColour(defaultBg_);
    font_ = wxFont(wxFontInfo(11).Family(wxFONTFAMILY_TELETYPE));
    boldFont_ = font_.Bold();
    updateMetrics();
    SetCursor(wxCursor(wxCURSOR_IBEAM));

    vt_ = vterm_new(rows_, cols_);
    vterm_set_utf8(vt_, 1);
    vterm_output_set_callback(vt_, &TerminalView::cbOutput, this);

    screen_ = vterm_obtain_screen(vt_);
    static VTermScreenCallbacks callbacks = [] {
        VTermScreenCallbacks cb{};
        cb.damage = &TerminalView::cbDamage;
        cb.moverect = &TerminalView::cbMoveRect;
        cb.movecursor = &TerminalView::cbMoveCursor;
        cb.settermprop = &TerminalView::cbSetTermProp;
        cb.bell = &TerminalView::cbBell;
        cb.sb_pushline = &TerminalView::cbPushLine;
        cb.sb_popline = &TerminalView::cbPopLine;
        return cb;
    }();
    vterm_screen_set_callbacks(screen_, &callbacks, this);
    vterm_screen_set_damage_merge(screen_, VTERM_DAMAGE_SCROLL);
    vterm_screen_enable_altscreen(screen_, 1);
    vterm_screen_reset(screen_, 1);

    Bind(wxEVT_PAINT, &TerminalView::onPaint, this);
    Bind(wxEVT_SIZE, &TerminalView::onSize, this);
    Bind(wxEVT_KEY_DOWN, &TerminalView::onKeyDown, this);
    Bind(wxEVT_CHAR, &TerminalView::onChar, this);
    Bind(wxEVT_MOUSEWHEEL, &TerminalView::onMouseWheel, this);
    Bind(wxEVT_LEFT_DOWN, &TerminalView::onLeftDown, this);
    Bind(wxEVT_LEFT_UP, &TerminalView::onLeftUp, this);
    Bind(wxEVT_MOTION, &TerminalView::onMotion, this);
    Bind(wxEVT_MIDDLE_DOWN, &TerminalView::onMiddleDown, this);
    Bind(wxEVT_CONTEXT_MENU, &TerminalView::onContextMenu, this);
    Bind(wxEVT_MOUSE_CAPTURE_LOST, &TerminalView::onCaptureLost, this);
    for (const auto type : {wxEVT_SCROLLWIN_TOP, wxEVT_SCROLLWIN_BOTTOM, wxEVT_SCROLLWIN_LINEUP,
                            wxEVT_SCROLLWIN_LINEDOWN, wxEVT_SCROLLWIN_PAGEUP,
                            wxEVT_SCROLLWIN_PAGEDOWN, wxEVT_SCROLLWIN_THUMBTRACK,
                            wxEVT_SCROLLWIN_THUMBRELEASE})
        Bind(type, &TerminalView::onScroll, this);
    Bind(wxEVT_SET_FOCUS, [this](wxFocusEvent& e) { Refresh(false); e.Skip(); });
    Bind(wxEVT_KILL_FOCUS, [this](wxFocusEvent& e) { Refresh(false); e.Skip(); });
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { copySelection(false); }, ID_Copy);
    Bind(wxEVT_MENU, [this](wxCommandEvent&) { paste(false); }, ID_Paste);

    updateScrollbar();
}

TerminalView::~TerminalView() {
    if (HasCapture()) ReleaseMouse();
    vterm_free(vt_);
}

// ---------------------------------------------------------------- libvterm glue

int TerminalView::cbDamage(VTermRect, void* user) {
    static_cast<TerminalView*>(user)->dirty_ = true;
    return 1;
}

int TerminalView::cbMoveRect(VTermRect, VTermRect, void* user) {
    static_cast<TerminalView*>(user)->dirty_ = true;
    return 1;
}

int TerminalView::cbMoveCursor(VTermPos pos, VTermPos, int visible, void* user) {
    auto* self = static_cast<TerminalView*>(user);
    self->cursor_ = pos;
    self->cursorVisible_ = visible != 0;
    self->dirty_ = true;
    return 1;
}

int TerminalView::cbSetTermProp(VTermProp prop, VTermValue* val, void* user) {
    auto* self = static_cast<TerminalView*>(user);
    switch (prop) {
    case VTERM_PROP_CURSORVISIBLE: self->cursorVisible_ = val->boolean != 0; break;
    case VTERM_PROP_ALTSCREEN:
        self->altScreen_ = val->boolean != 0;
        self->scrollTo(0);
        break;
    case VTERM_PROP_TITLE:
        if (val->string.initial) self->title_.clear();
        self->title_.append(val->string.str, val->string.len);
        if (val->string.final && self->onTitle) self->onTitle(wxString::FromUTF8(self->title_));
        break;
    default: break;
    }
    self->dirty_ = true;
    return 1;
}

int TerminalView::cbBell(void*) {
    wxBell();
    return 1;
}

int TerminalView::cbPushLine(int cols, const VTermScreenCell* cells, void* user) {
    auto* self = static_cast<TerminalView*>(user);
    self->scrollback_.emplace_back(cells, cells + cols);
    if (self->scrollback_.size() > kMaxScrollback) self->scrollback_.pop_front();
    // Keep a scrolled-back view and any selection pointing at the same text.
    if (self->scrollOffset_ > 0)
        self->scrollOffset_ = std::min<int>(self->scrollOffset_ + 1, self->scrollback_.size());
    if (self->hasSelection_ || self->selecting_) {
        self->selAnchor_.y -= 1;
        self->selEnd_.y -= 1;
    }
    return 1;
}

int TerminalView::cbPopLine(int cols, VTermScreenCell* cells, void* user) {
    auto* self = static_cast<TerminalView*>(user);
    if (self->scrollback_.empty()) return 0;
    const auto& line = self->scrollback_.back();
    for (int c = 0; c < cols; ++c)
        cells[c] = c < static_cast<int>(line.size()) ? line[c] : blankCell();
    self->scrollback_.pop_back();
    if (self->scrollOffset_ > static_cast<int>(self->scrollback_.size()))
        self->scrollOffset_ = static_cast<int>(self->scrollback_.size());
    return 1;
}

void TerminalView::cbOutput(const char* s, size_t len, void* user) {
    auto* self = static_cast<TerminalView*>(user);
    if (self->inputEnabled_ && self->onInput) self->onInput(std::string(s, len));
}

// ---------------------------------------------------------------- public API

void TerminalView::feed(const std::string& bytes) {
    vterm_input_write(vt_, bytes.data(), bytes.size());
    flushDamage();
}

void TerminalView::setInputEnabled(bool enabled) {
    inputEnabled_ = enabled;
    Refresh(false);
}

void TerminalView::flushDamage() {
    vterm_screen_flush_damage(screen_);
    updateScrollbar();
    if (dirty_) {
        dirty_ = false;
        Refresh(false);
    }
}

// ---------------------------------------------------------------- geometry

void TerminalView::updateMetrics() {
    wxClientDC dc(this);
    dc.SetFont(font_);
    const wxSize sz = dc.GetTextExtent("M");
    cellW_ = std::max(1, sz.x);
    cellH_ = std::max(1, dc.GetCharHeight());
}

void TerminalView::onSize(wxSizeEvent& event) {
    updateTerminalSize();
    event.Skip();
}

void TerminalView::updateTerminalSize() {
    const wxSize client = GetClientSize();
    const int cols = std::max(2, client.x / cellW_);
    const int rows = std::max(1, client.y / cellH_);
    if (rows == rows_ && cols == cols_) return;
    rows_ = rows;
    cols_ = cols;
    vterm_set_size(vt_, rows_, cols_);
    flushDamage();
    if (onResize) onResize(rows_, cols_);
    Refresh(false);
}

void TerminalView::updateScrollbar() {
    const int total = static_cast<int>(scrollback_.size()) + rows_;
    const int pos = static_cast<int>(scrollback_.size()) - scrollOffset_;
    SetScrollbar(wxVERTICAL, pos, rows_, total);
}

void TerminalView::scrollTo(int offset) {
    offset = std::clamp(offset, 0, static_cast<int>(scrollback_.size()));
    if (offset == scrollOffset_) return;
    scrollOffset_ = offset;
    updateScrollbar();
    Refresh(false);
}

void TerminalView::onScroll(wxScrollWinEvent& event) {
    const int top = static_cast<int>(scrollback_.size());  // scrollbar position of the live screen
    const int pos = top - scrollOffset_;
    int newPos = pos;
    const auto type = event.GetEventType();
    if (type == wxEVT_SCROLLWIN_TOP) newPos = 0;
    else if (type == wxEVT_SCROLLWIN_BOTTOM) newPos = top;
    else if (type == wxEVT_SCROLLWIN_LINEUP) newPos = pos - 1;
    else if (type == wxEVT_SCROLLWIN_LINEDOWN) newPos = pos + 1;
    else if (type == wxEVT_SCROLLWIN_PAGEUP) newPos = pos - rows_;
    else if (type == wxEVT_SCROLLWIN_PAGEDOWN) newPos = pos + rows_;
    else newPos = event.GetPosition();
    scrollTo(top - newPos);
}

// ---------------------------------------------------------------- drawing

VTermScreenCell TerminalView::cellAt(int line, int col) const {
    if (line >= 0) {
        VTermScreenCell cell;
        if (line < rows_ && col < cols_ && vterm_screen_get_cell(screen_, VTermPos{line, col}, &cell))
            return cell;
        return blankCell();
    }
    const int idx = static_cast<int>(scrollback_.size()) + line;
    if (idx < 0) return blankCell();
    const auto& row = scrollback_[static_cast<std::size_t>(idx)];
    return col < static_cast<int>(row.size()) ? row[static_cast<std::size_t>(col)] : blankCell();
}

wxColour TerminalView::toColour(VTermColor color, bool foreground) const {
    if (foreground && VTERM_COLOR_IS_DEFAULT_FG(&color)) return defaultFg_;
    if (!foreground && VTERM_COLOR_IS_DEFAULT_BG(&color)) return defaultBg_;
    vterm_screen_convert_color_to_rgb(screen_, &color);
    return wxColour(color.rgb.red, color.rgb.green, color.rgb.blue);
}

void TerminalView::onPaint(wxPaintEvent&) {
    wxAutoBufferedPaintDC dc(this);
    dc.SetBackground(wxBrush(defaultBg_));
    dc.Clear();
    dc.SetBackgroundMode(wxBRUSHSTYLE_TRANSPARENT);

    for (int r = 0; r < rows_; ++r) {
        const int line = r - scrollOffset_;
        const int y = r * cellH_;
        for (int c = 0; c < cols_;) {
            const VTermScreenCell cell = cellAt(line, c);
            const int width = std::max(1, static_cast<int>(cell.width));

            wxColour fg = toColour(cell.fg, true);
            wxColour bg = toColour(cell.bg, false);
            if (cell.attrs.reverse) std::swap(fg, bg);
            if (isSelected(line, c)) std::swap(fg, bg);
            const bool isCursor = line == cursor_.row && c == cursor_.col && cursorVisible_ &&
                                  inputEnabled_ && scrollOffset_ == 0;
            if (isCursor && HasFocus()) std::swap(fg, bg);

            const wxRect rect(c * cellW_, y, width * cellW_, cellH_);
            if (bg != defaultBg_) {
                dc.SetBrush(wxBrush(bg));
                dc.SetPen(*wxTRANSPARENT_PEN);
                dc.DrawRectangle(rect);
            }

            wxString text;
            for (int i = 0; i < VTERM_MAX_CHARS_PER_CELL && cell.chars[i]; ++i)
                text += wxUniChar(cell.chars[i]);
            if (!text.empty() && text != " " && !cell.attrs.conceal) {
                dc.SetFont(cell.attrs.bold ? boldFont_ : font_);
                dc.SetTextForeground(fg);
                dc.DrawText(text, rect.x, y);
            }
            if (cell.attrs.underline) {
                dc.SetPen(wxPen(fg));
                dc.DrawLine(rect.x, y + cellH_ - 1, rect.GetRight() + 1, y + cellH_ - 1);
            }
            if (cell.attrs.strike) {
                dc.SetPen(wxPen(fg));
                dc.DrawLine(rect.x, y + cellH_ / 2, rect.GetRight() + 1, y + cellH_ / 2);
            }
            if (isCursor && !HasFocus()) {
                dc.SetBrush(*wxTRANSPARENT_BRUSH);
                dc.SetPen(wxPen(defaultFg_));
                dc.DrawRectangle(rect);
            }
            c += width;  // the second half of a wide character has nothing to draw
        }
    }
}

// ---------------------------------------------------------------- keyboard

void TerminalView::onKeyDown(wxKeyEvent& event) {
    const int code = event.GetKeyCode();
    if (onShortcut && onShortcut(event)) return;

    if (event.RawControlDown() && event.ShiftDown() && !event.AltDown()) {
        if (code == 'C') return copySelection(false);
        if (code == 'V') return paste(false);
    }
    if (event.ShiftDown() && !event.RawControlDown() && !altScreen_) {
        if (code == WXK_PAGEUP) return scrollTo(scrollOffset_ + rows_ - 1);
        if (code == WXK_PAGEDOWN) return scrollTo(scrollOffset_ - (rows_ - 1));
    }

    const VTermKey key = mapKey(code);
    if (key == VTERM_KEY_NONE) {
        event.Skip();  // printable keys arrive as wxEVT_CHAR
        return;
    }
    if (!inputEnabled_) return;
    scrollTo(0);
    vterm_keyboard_key(vt_, key, modifiers(event));
}

void TerminalView::onChar(wxKeyEvent& event) {
    const wxChar uc = event.GetUnicodeKey();
    if (uc == WXK_NONE) {
        event.Skip();
        return;
    }
    if (!inputEnabled_) return;
    scrollTo(0);

    const auto c = static_cast<uint32_t>(uc);
    int mod = modifiers(event);
    if (c < 0x20 || c == 0x7F) mod &= ~VTERM_MOD_CTRL;  // already a control character
    vterm_keyboard_unichar(vt_, c, static_cast<VTermModifier>(mod));
}

// ---------------------------------------------------------------- mouse, selection, clipboard

void TerminalView::onMouseWheel(wxMouseEvent& event) {
    const int lines = 3 * (event.GetWheelRotation() > 0 ? 1 : -1);
    if (altScreen_) {
        // Full-screen programs (less, vim, top) get arrow keys, like most terminals do.
        if (!inputEnabled_) return;
        for (int i = 0; i < std::abs(lines); ++i)
            vterm_keyboard_key(vt_, lines > 0 ? VTERM_KEY_UP : VTERM_KEY_DOWN, VTERM_MOD_NONE);
        return;
    }
    scrollTo(scrollOffset_ + lines);
}

wxPoint TerminalView::cellFromPixel(const wxPoint& pt) const {
    const int col = std::clamp(pt.x / cellW_, 0, cols_ - 1);
    const int row = std::clamp(pt.y / cellH_, 0, rows_ - 1);
    return {col, row - scrollOffset_};
}

void TerminalView::onLeftDown(wxMouseEvent& event) {
    SetFocus();
    selAnchor_ = selEnd_ = cellFromPixel(event.GetPosition());
    selecting_ = true;
    hasSelection_ = false;
    if (!HasCapture()) CaptureMouse();
    Refresh(false);
}

void TerminalView::onMotion(wxMouseEvent& event) {
    if (!selecting_ || !event.LeftIsDown()) return;
    // Dragging past the edges scrolls through the scrollback.
    if (event.GetPosition().y < 0) scrollTo(scrollOffset_ + 1);
    else if (event.GetPosition().y >= rows_ * cellH_) scrollTo(scrollOffset_ - 1);
    selEnd_ = cellFromPixel(event.GetPosition());
    hasSelection_ = selEnd_ != selAnchor_;
    Refresh(false);
}

void TerminalView::onLeftUp(wxMouseEvent&) {
    if (HasCapture()) ReleaseMouse();
    if (!selecting_) return;
    selecting_ = false;
    if (hasSelection_) copySelection(true);  // X11-style primary selection
}

void TerminalView::onCaptureLost(wxMouseCaptureLostEvent&) { selecting_ = false; }

void TerminalView::onMiddleDown(wxMouseEvent&) {
    SetFocus();
    paste(true);
}

void TerminalView::onContextMenu(wxContextMenuEvent&) {
    wxMenu menu;
    menu.Append(ID_Copy, "&Copy\tCtrl+Shift+C")->Enable(hasSelection_);
    menu.Append(ID_Paste, "&Paste\tCtrl+Shift+V")->Enable(inputEnabled_);
    PopupMenu(&menu);
}

bool TerminalView::isSelected(int line, int col) const {
    if (!hasSelection_) return false;
    auto before = [](const wxPoint& a, const wxPoint& b) {
        return a.y < b.y || (a.y == b.y && a.x < b.x);
    };
    wxPoint start = selAnchor_, end = selEnd_;
    if (before(end, start)) std::swap(start, end);
    const wxPoint p(col, line);
    return !before(p, start) && before(p, end);  // [start, end)
}

wxString TerminalView::selectedText() const {
    if (!hasSelection_) return {};
    wxPoint start = selAnchor_, end = selEnd_;
    if (end.y < start.y || (end.y == start.y && end.x < start.x)) std::swap(start, end);

    std::string out;
    for (int line = start.y; line <= end.y; ++line) {
        const int from = line == start.y ? start.x : 0;
        const int to = line == end.y ? end.x : cols_;
        std::string text;
        for (int c = from; c < to;) {
            const VTermScreenCell cell = cellAt(line, c);
            if (!cell.chars[0]) text += ' ';
            for (int i = 0; i < VTERM_MAX_CHARS_PER_CELL && cell.chars[i]; ++i)
                text += toUtf8(cell.chars[i]);
            c += std::max(1, static_cast<int>(cell.width));
        }
        if (line != end.y || to == cols_) {
            while (!text.empty() && text.back() == ' ') text.pop_back();
        }
        out += text;
        if (line != end.y) out += '\n';
    }
    return wxString::FromUTF8(out);
}

void TerminalView::copySelection(bool primary) {
    const wxString text = selectedText();
    if (text.empty()) return;
    wxTheClipboard->UsePrimarySelection(primary);
    if (wxTheClipboard->Open()) {
        wxTheClipboard->SetData(new wxTextDataObject(text));
        wxTheClipboard->Close();
    }
    wxTheClipboard->UsePrimarySelection(false);
}

void TerminalView::paste(bool primary) {
    if (!inputEnabled_) return;
    wxString text;
    wxTheClipboard->UsePrimarySelection(primary);
    if (wxTheClipboard->Open()) {
        if (wxTheClipboard->IsSupported(wxDF_UNICODETEXT) || wxTheClipboard->IsSupported(wxDF_TEXT)) {
            wxTextDataObject data;
            if (wxTheClipboard->GetData(data)) text = data.GetText();
        }
        wxTheClipboard->Close();
    }
    wxTheClipboard->UsePrimarySelection(false);
    if (text.empty()) return;

    std::string utf8 = text.utf8_string();
    // Terminals send CR for Enter; normalise CRLF/LF line endings to CR.
    std::string normalised;
    for (std::size_t i = 0; i < utf8.size(); ++i) {
        if (utf8[i] == '\r' && i + 1 < utf8.size() && utf8[i + 1] == '\n') continue;
        normalised += utf8[i] == '\n' ? '\r' : utf8[i];
    }
    scrollTo(0);
    vterm_keyboard_start_paste(vt_);  // emits ESC[200~ if the program enabled bracketed paste
    sendText(normalised);
    vterm_keyboard_end_paste(vt_);
}

void TerminalView::sendText(const std::string& utf8) {
    if (inputEnabled_ && onInput) onInput(utf8);
}

}  // namespace magshell
