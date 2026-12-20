#include "elfo_term.h"

#include <string.h>

static bool parse_sgr_mouse(const unsigned char *buf,
                            size_t len,
                            ElfoInputEvent *out_ev,
                            size_t *out_consumed) {
    /* Expect "\x1b[<b;x;yM" or "\x1b[<b;x;ym" */
    if (len < 9u || buf[0] != 0x1bu || buf[1] != '[' || buf[2] != '<') {
        return false;
    }
    size_t i = 3u;
    int vals[3] = {0, 0, 0};
    int part = 0;
    bool has_digit = false;
    while (i < len) {
        unsigned char c = buf[i];
        if (c >= '0' && c <= '9') {
            vals[part] = vals[part] * 10 + (int)(c - '0');
            has_digit = true;
            i++;
        } else if (c == ';' && part < 2 && has_digit) {
            part++;
            has_digit = false;
            i++;
        } else if ((c == 'M' || c == 'm') && part == 2 && has_digit) {
            int btn = vals[0];
            out_ev->mouse_x = vals[1];
            out_ev->mouse_y = vals[2];
            if (btn == 64) {
                out_ev->kind = ELFO_KEY_MOUSE_WHEEL_UP;
            } else if (btn == 65) {
                out_ev->kind = ELFO_KEY_MOUSE_WHEEL_DOWN;
            } else if ((btn & 3) == 0 && c == 'M') {
                out_ev->kind = ELFO_KEY_MOUSE_LEFT;
            } else {
                out_ev->kind = ELFO_KEY_NONE;
            }
            *out_consumed = i + 1u;
            return true;
        } else {
            return false;
        }
    }
    return false;
}

size_t elfo_input_parse_bytes(const unsigned char *buf,
                              size_t len,
                              ElfoInputEvent *out_ev) {
    if (!buf || len == 0u || !out_ev) {
        return 0u;
    }
    memset(out_ev, 0, sizeof(*out_ev));

    unsigned char c0 = buf[0];
    if (c0 == 3u) {
        out_ev->kind = ELFO_KEY_QUIT;
        return 1u;
    }
    if (c0 == '\r' || c0 == '\n') {
        out_ev->kind = ELFO_KEY_ENTER;
        return 1u;
    }
    if (c0 == '\t') {
        out_ev->kind = ELFO_KEY_TAB;
        return 1u;
    }
    if (c0 == 0x7fu || c0 == 0x08u) {
        out_ev->kind = ELFO_KEY_BACKSPACE;
        return 1u;
    }

    if (c0 == 0x1bu) {
        if (len == 1u) {
            out_ev->kind = ELFO_KEY_ESC;
            return 1u;
        }
        if (buf[1] == '[' && len >= 3u) {
            if (buf[2] == '<') {
                size_t consumed = 0u;
                if (parse_sgr_mouse(buf, len, out_ev, &consumed)) {
                    return consumed;
                }
            }
            switch (buf[2]) {
            case 'A': out_ev->kind = ELFO_KEY_UP; return 3u;
            case 'B': out_ev->kind = ELFO_KEY_DOWN; return 3u;
            case 'C': out_ev->kind = ELFO_KEY_RIGHT; return 3u;
            case 'D': out_ev->kind = ELFO_KEY_LEFT; return 3u;
            case 'H': out_ev->kind = ELFO_KEY_HOME; return 3u;
            case 'F': out_ev->kind = ELFO_KEY_END; return 3u;
            case 'Z': out_ev->kind = ELFO_KEY_SHIFT_TAB; return 3u;
            default:
                break;
            }
            if (len >= 4u && buf[3] == '~') {
                switch (buf[2]) {
                case '1': out_ev->kind = ELFO_KEY_HOME; return 4u;
                case '4': out_ev->kind = ELFO_KEY_END; return 4u;
                case '5': out_ev->kind = ELFO_KEY_PGUP; return 4u;
                case '6': out_ev->kind = ELFO_KEY_PGDN; return 4u;
                default: break;
                }
            }
            /* Skip unrecognized CSI sequence cleanly */
            size_t i = 2u;
            while (i < len && !(buf[i] >= 0x40u && buf[i] <= 0x7eu)) {
                i++;
            }
            return (i < len) ? (i + 1u) : len;
        }
        if (buf[1] == 'O' && len >= 3u) {
            if (buf[2] == 'H') { out_ev->kind = ELFO_KEY_HOME; return 3u; }
            if (buf[2] == 'F') { out_ev->kind = ELFO_KEY_END; return 3u; }
            return 3u;
        }
        out_ev->kind = ELFO_KEY_ESC;
        return 1u;
    }

    if (c0 >= 32u && c0 <= 126u) {
        out_ev->kind = ELFO_KEY_CHAR;
        out_ev->ch = (char)c0;
        return 1u;
    }
    return 1u;
}
