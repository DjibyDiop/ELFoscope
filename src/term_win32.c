#ifdef _WIN32

#include "elfo_term.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <io.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static HANDLE                    g_h_in = INVALID_HANDLE_VALUE;
static HANDLE                    g_h_out = INVALID_HANDLE_VALUE;
static DWORD                     g_orig_in_mode = 0;
static DWORD                     g_orig_out_mode = 0;
static bool                      g_modes_saved = false;
static bool                      g_term_active = false;
static volatile LONG             g_got_resize = 0;
static volatile LONG             g_got_interrupt = 0;

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&g_got_interrupt, 1);
        return TRUE;
    }
    return FALSE;
}

static void win32_atexit_restore(void) {
    elfo_term_leave();
}

bool elfo_term_is_tty(void) {
    HANDLE hin = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD m_in = 0, m_out = 0;
    if (hin == INVALID_HANDLE_VALUE || hout == INVALID_HANDLE_VALUE) {
        return false;
    }
    return GetConsoleMode(hin, &m_in) != 0 && GetConsoleMode(hout, &m_out) != 0;
}

bool elfo_term_get_size(int *out_cols, int *out_rows) {
    HANDLE hout = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info;
    if (hout != INVALID_HANDLE_VALUE && GetConsoleScreenBufferInfo(hout, &info)) {
        if (out_cols) *out_cols = (int)(info.srWindow.Right - info.srWindow.Left + 1);
        if (out_rows) *out_rows = (int)(info.srWindow.Bottom - info.srWindow.Top + 1);
        return true;
    }
    if (out_cols) *out_cols = 80;
    if (out_rows) *out_rows = 24;
    return false;
}

int elfo_term_enter(ElfoTermCaps *out_caps) {
    if (out_caps) {
        memset(out_caps, 0, sizeof(*out_caps));
    }
    if (!elfo_term_is_tty()) {
        return -1;
    }

    g_h_in = GetStdHandle(STD_INPUT_HANDLE);
    g_h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!GetConsoleMode(g_h_in, &g_orig_in_mode) ||
        !GetConsoleMode(g_h_out, &g_orig_out_mode)) {
        return -1;
    }
    g_modes_saved = true;

    DWORD out_mode = g_orig_out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING |
                     DISABLE_NEWLINE_AUTO_RETURN;
    if (!SetConsoleMode(g_h_out, out_mode)) {
        g_modes_saved = false;
        return -1;
    }

    DWORD in_mode = (g_orig_in_mode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT)) |
                    ENABLE_WINDOW_INPUT | ENABLE_MOUSE_INPUT | ENABLE_EXTENDED_FLAGS;
    in_mode &= ~ENABLE_QUICK_EDIT_MODE;
    if (!SetConsoleMode(g_h_in, in_mode)) {
        (void)SetConsoleMode(g_h_out, g_orig_out_mode);
        g_modes_saved = false;
        return -1;
    }

    (void)SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    (void)atexit(win32_atexit_restore);
    g_term_active = true;
    InterlockedExchange(&g_got_resize, 0);
    InterlockedExchange(&g_got_interrupt, 0);

    const char *enter_seq = "\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H";
    (void)elfo_term_write_str(enter_seq, strlen(enter_seq));

    if (out_caps) {
        out_caps->is_tty = true;
        out_caps->vt_supported = true;
        (void)elfo_term_get_size(&out_caps->cols, &out_caps->rows);
    }
    return 0;
}

void elfo_term_leave(void) {
    if (g_term_active) {
        const char *leave_seq = "\x1b[0m\x1b[?25h\x1b[?1049l";
        (void)elfo_term_write_str(leave_seq, strlen(leave_seq));
        g_term_active = false;
    }
    if (g_modes_saved) {
        if (g_h_in != INVALID_HANDLE_VALUE) {
            (void)SetConsoleMode(g_h_in, g_orig_in_mode);
        }
        if (g_h_out != INVALID_HANDLE_VALUE) {
            (void)SetConsoleMode(g_h_out, g_orig_out_mode);
        }
        g_modes_saved = false;
    }
}

bool elfo_term_consume_resize(int *out_cols, int *out_rows) {
    if (InterlockedExchange(&g_got_resize, 0) == 0) {
        return false;
    }
    return elfo_term_get_size(out_cols, out_rows);
}

bool elfo_term_interrupted(void) {
    return InterlockedCompareExchange(&g_got_interrupt, 0, 0) != 0;
}

int elfo_term_poll_event(int timeout_ms, ElfoInputEvent *out_ev) {
    if (!out_ev) {
        return -1;
    }
    memset(out_ev, 0, sizeof(*out_ev));

    if (elfo_term_interrupted()) {
        out_ev->kind = ELFO_KEY_QUIT;
        return 1;
    }

    DWORD wait_ms = (timeout_ms < 0) ? INFINITE : (DWORD)timeout_ms;
    DWORD wr = WaitForSingleObject(g_h_in, wait_ms);
    if (wr == WAIT_TIMEOUT) {
        return 0;
    }
    if (wr != WAIT_OBJECT_0) {
        return -1;
    }

    INPUT_RECORD rec;
    DWORD nread = 0;
    if (!ReadConsoleInputA(g_h_in, &rec, 1, &nread) || nread == 0) {
        return 0;
    }

    if (rec.EventType == WINDOW_BUFFER_SIZE_EVENT) {
        InterlockedExchange(&g_got_resize, 1);
        out_ev->kind = ELFO_KEY_RESIZE;
        return 1;
    }
    if (rec.EventType == MOUSE_EVENT) {
        MOUSE_EVENT_RECORD me = rec.Event.MouseEvent;
        out_ev->mouse_x = (int)me.dwMousePosition.X + 1;
        out_ev->mouse_y = (int)me.dwMousePosition.Y + 1;
        if (me.dwEventFlags == MOUSE_WHEELED) {
            short delta = (short)HIWORD(me.dwButtonState);
            out_ev->kind = (delta > 0) ? ELFO_KEY_MOUSE_WHEEL_UP : ELFO_KEY_MOUSE_WHEEL_DOWN;
            return 1;
        }
        if (me.dwEventFlags == 0 && (me.dwButtonState & FROM_LEFT_1ST_BUTTON_PRESSED) != 0) {
            out_ev->kind = ELFO_KEY_MOUSE_LEFT;
            return 1;
        }
        return 0;
    }
    if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) {
        KEY_EVENT_RECORD ke = rec.Event.KeyEvent;
        WORD vk = ke.wVirtualKeyCode;
        char ch = ke.uChar.AsciiChar;
        if (ch == 3) {
            out_ev->kind = ELFO_KEY_QUIT;
            return 1;
        }
        switch (vk) {
        case VK_UP:     out_ev->kind = ELFO_KEY_UP; return 1;
        case VK_DOWN:   out_ev->kind = ELFO_KEY_DOWN; return 1;
        case VK_LEFT:   out_ev->kind = ELFO_KEY_LEFT; return 1;
        case VK_RIGHT:  out_ev->kind = ELFO_KEY_RIGHT; return 1;
        case VK_PRIOR:  out_ev->kind = ELFO_KEY_PGUP; return 1;
        case VK_NEXT:   out_ev->kind = ELFO_KEY_PGDN; return 1;
        case VK_HOME:   out_ev->kind = ELFO_KEY_HOME; return 1;
        case VK_END:    out_ev->kind = ELFO_KEY_END; return 1;
        case VK_ESCAPE: out_ev->kind = ELFO_KEY_ESC; return 1;
        case VK_RETURN: out_ev->kind = ELFO_KEY_ENTER; return 1;
        case VK_BACK:   out_ev->kind = ELFO_KEY_BACKSPACE; return 1;
        case VK_TAB:
            out_ev->kind = ((ke.dwControlKeyState & SHIFT_PRESSED) != 0)
                           ? ELFO_KEY_SHIFT_TAB
                           : ELFO_KEY_TAB;
            return 1;
        default:
            if (ch >= 32 && ch <= 126) {
                out_ev->kind = ELFO_KEY_CHAR;
                out_ev->ch = ch;
                return 1;
            }
            break;
        }
    }
    return 0;
}

int elfo_term_write_str(const char *data, size_t len) {
    if (!data && len > 0u) {
        return -1;
    }
    DWORD written = 0;
    if (g_h_out != INVALID_HANDLE_VALUE) {
        if (!WriteConsoleA(g_h_out, data, (DWORD)len, &written, NULL)) {
            return -1;
        }
        return 0;
    }
    return (fwrite(data, 1u, len, stdout) == len) ? 0 : -1;
}

#else
typedef int elfo_term_win32_unused_t;
#endif
