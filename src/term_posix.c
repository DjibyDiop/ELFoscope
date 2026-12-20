#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L

#include "elfo_term.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

static struct termios           g_orig_tios;
static bool                     g_tios_saved = false;
static bool                     g_term_active = false;
static volatile sig_atomic_t    g_got_resize = 0;
static volatile sig_atomic_t    g_got_interrupt = 0;

static void handle_sigwinch(int sig) {
    (void)sig;
    g_got_resize = 1;
}

static void handle_sigint_term(int sig) {
    (void)sig;
    g_got_interrupt = 1;
}

static void atexit_restore(void) {
    elfo_term_leave();
}

bool elfo_term_is_tty(void) {
    const char *term = getenv("TERM");
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        return false;
    }
    if (!term || term[0] == '\0' || strcmp(term, "dumb") == 0) {
        return false;
    }
    return true;
}

bool elfo_term_get_size(int *out_cols, int *out_rows) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        if (out_cols) *out_cols = (int)ws.ws_col;
        if (out_rows) *out_rows = (int)ws.ws_row;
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
    if (tcgetattr(STDIN_FILENO, &g_orig_tios) != 0) {
        return -1;
    }
    g_tios_saved = true;

    struct termios raw = g_orig_tios;
    raw.c_iflag &= ~(unsigned)(BRKINT | ICRNL | INPCK | ISTRIP | IXON);
    raw.c_oflag &= ~(unsigned)(OPOST);
    raw.c_cflag |= (unsigned)(CS8);
    raw.c_lflag &= ~(unsigned)(ECHO | ICANON | IEXTEN);
    raw.c_lflag |= (unsigned)(ISIG);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) != 0) {
        g_tios_saved = false;
        return -1;
    }

    struct sigaction sa_winch;
    memset(&sa_winch, 0, sizeof(sa_winch));
    sa_winch.sa_handler = handle_sigwinch;
    sigemptyset(&sa_winch.sa_mask);
    (void)sigaction(SIGWINCH, &sa_winch, NULL);

    struct sigaction sa_int;
    memset(&sa_int, 0, sizeof(sa_int));
    sa_int.sa_handler = handle_sigint_term;
    sigemptyset(&sa_int.sa_mask);
    (void)sigaction(SIGINT, &sa_int, NULL);
    (void)sigaction(SIGTERM, &sa_int, NULL);

    (void)atexit(atexit_restore);
    g_term_active = true;
    g_got_resize = 0;
    g_got_interrupt = 0;

    /* Alt screen + hide cursor + enable SGR mouse */
    const char *enter_seq = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[2J\x1b[H";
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
        const char *leave_seq = "\x1b[?1006l\x1b[?1000l\x1b[0m\x1b[?25h\x1b[?1049l";
        (void)elfo_term_write_str(leave_seq, strlen(leave_seq));
        g_term_active = false;
    }
    if (g_tios_saved) {
        (void)tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_tios);
        g_tios_saved = false;
    }
}

bool elfo_term_consume_resize(int *out_cols, int *out_rows) {
    if (!g_got_resize) {
        return false;
    }
    g_got_resize = 0;
    return elfo_term_get_size(out_cols, out_rows);
}

bool elfo_term_interrupted(void) {
    return g_got_interrupt != 0;
}

int elfo_term_poll_event(int timeout_ms, ElfoInputEvent *out_ev) {
    if (!out_ev) {
        return -1;
    }
    memset(out_ev, 0, sizeof(*out_ev));

    if (g_got_interrupt) {
        out_ev->kind = ELFO_KEY_QUIT;
        return 1;
    }
    if (g_got_resize) {
        out_ev->kind = ELFO_KEY_RESIZE;
        return 1;
    }

    struct pollfd pfd;
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;

    int pr = poll(&pfd, 1u, timeout_ms);
    if (pr < 0) {
        if (errno == EINTR) {
            if (g_got_interrupt) {
                out_ev->kind = ELFO_KEY_QUIT;
                return 1;
            }
            if (g_got_resize) {
                out_ev->kind = ELFO_KEY_RESIZE;
                return 1;
            }
            return 0;
        }
        return -1;
    }
    if (pr == 0 || (pfd.revents & POLLIN) == 0) {
        return 0;
    }

    unsigned char buf[64];
    ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
    if (n <= 0) {
        return (n == 0) ? 0 : -1;
    }

    if (buf[0] == 0x1bu && n == 1) {
        /* Briefly wait up to 25ms for trailing CSI bytes */
        struct pollfd pfd2;
        pfd2.fd = STDIN_FILENO;
        pfd2.events = POLLIN;
        pfd2.revents = 0;
        if (poll(&pfd2, 1u, 25) > 0 && (pfd2.revents & POLLIN) != 0) {
            ssize_t extra = read(STDIN_FILENO, buf + 1, sizeof(buf) - 1u);
            if (extra > 0) {
                n += extra;
            }
        }
    }

    (void)elfo_input_parse_bytes(buf, (size_t)n, out_ev);
    return (out_ev->kind != ELFO_KEY_NONE) ? 1 : 0;
}

int elfo_term_write_str(const char *data, size_t len) {
    if (!data && len > 0u) {
        return -1;
    }
    size_t off = 0u;
    while (off < len) {
        ssize_t w = write(STDOUT_FILENO, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

#else
typedef int elfo_term_posix_unused_t;
#endif
