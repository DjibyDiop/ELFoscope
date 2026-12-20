#ifndef ELFO_TERM_H
#define ELFO_TERM_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    ELFO_KEY_NONE = 0,
    ELFO_KEY_CHAR,
    ELFO_KEY_UP,
    ELFO_KEY_DOWN,
    ELFO_KEY_LEFT,
    ELFO_KEY_RIGHT,
    ELFO_KEY_PGUP,
    ELFO_KEY_PGDN,
    ELFO_KEY_HOME,
    ELFO_KEY_END,
    ELFO_KEY_TAB,
    ELFO_KEY_SHIFT_TAB,
    ELFO_KEY_ENTER,
    ELFO_KEY_BACKSPACE,
    ELFO_KEY_ESC,
    ELFO_KEY_RESIZE,
    ELFO_KEY_QUIT,
    ELFO_KEY_MOUSE_LEFT,
    ELFO_KEY_MOUSE_WHEEL_UP,
    ELFO_KEY_MOUSE_WHEEL_DOWN
} ElfoKeyKind;

typedef struct {
    ElfoKeyKind kind;
    char        ch;
    int         mouse_x;
    int         mouse_y;
} ElfoInputEvent;

typedef struct {
    bool is_tty;
    bool vt_supported;
    int  cols;
    int  rows;
} ElfoTermCaps;

/* Portable terminal control (implemented in src/term_posix.c / src/term_win32.c) */
bool elfo_term_is_tty(void);
int  elfo_term_enter(ElfoTermCaps *out_caps);
void elfo_term_leave(void);
bool elfo_term_get_size(int *out_cols, int *out_rows);
bool elfo_term_consume_resize(int *out_cols, int *out_rows);
bool elfo_term_interrupted(void);
int  elfo_term_poll_event(int timeout_ms, ElfoInputEvent *out_ev);
int  elfo_term_write_str(const char *data, size_t len);

/* Pure VT100/ANSI input decoder (src/tui_input.c) */
size_t elfo_input_parse_bytes(const unsigned char *buf,
                              size_t len,
                              ElfoInputEvent *out_ev);

#ifdef __cplusplus
}
#endif

#endif /* ELFO_TERM_H */
