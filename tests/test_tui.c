#include "elfo_tui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            g_pass++;                                                    \
        } else {                                                         \
            g_fail++;                                                    \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__);    \
        }                                                                \
    } while (0)

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xffffffffu));
    wr32(p + 4, (uint32_t)((v >> 32) & 0xffffffffu));
}

static size_t build_sample_elf(uint8_t *buf, size_t cap) {
    if (cap < 256u) {
        return 0u;
    }
    memset(buf, 0, cap);
    buf[0] = 0x7fu; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
    buf[4] = ELFO_ELFCLASS64; buf[5] = ELFO_ELFDATA2LSB; buf[6] = 1u;
    wr16(buf + 16u, ELFO_ET_EXEC);
    wr16(buf + 18u, ELFO_EM_X86_64);
    wr32(buf + 20u, 1u);
    wr64(buf + 24u, 0x401080ULL);
    wr64(buf + 32u, 64ULL);
    wr16(buf + 52u, 64u);
    wr16(buf + 54u, 56u);
    wr16(buf + 56u, 2u);

    uint8_t *ph0 = buf + 64u;
    wr32(ph0 + 0u, ELFO_PT_LOAD);
    wr32(ph0 + 4u, ELFO_PF_R | ELFO_PF_X);
    wr64(ph0 + 8u, 0ULL);
    wr64(ph0 + 16u, 0x401000ULL);
    wr64(ph0 + 24u, 0x401000ULL);
    wr64(ph0 + 32u, 256ULL);
    wr64(ph0 + 40u, 256ULL);
    wr64(ph0 + 48u, 0x1000ULL);

    uint8_t *ph1 = buf + 120u;
    wr32(ph1 + 0u, ELFO_PT_GNU_STACK);
    wr32(ph1 + 4u, ELFO_PF_R | ELFO_PF_W);
    wr64(ph1 + 48u, 16ULL);
    return 256u;
}

static bool stub_open_fail(ElfoTuiDocument *doc, const char *path, void *ctx) {
    (void)ctx;
    snprintf(doc->load_error, sizeof(doc->load_error), "Missing '%s'", path);
    return false;
}

int main(void) {
    /* 1. Input sequence decoder tests */
    {
        ElfoInputEvent ev;
        const unsigned char up[] = { 0x1bu, '[', 'A' };
        const unsigned char stab[] = { 0x1bu, '[', 'Z' };
        const unsigned char pgdn[] = { 0x1bu, '[', '6', '~' };
        const unsigned char wheel[] = { 0x1bu, '[', '<', '6', '4', ';', '1', '0', ';', '5', 'M' };
        const unsigned char click[] = { 0x1bu, '[', '<', '0', ';', '1', '2', ';', '8', 'M' };
        const unsigned char ctrlc[] = { 3u };

        CHECK(elfo_input_parse_bytes(up, sizeof(up), &ev) == 3u && ev.kind == ELFO_KEY_UP,
              "decode arrow up");
        CHECK(elfo_input_parse_bytes(stab, sizeof(stab), &ev) == 3u && ev.kind == ELFO_KEY_SHIFT_TAB,
              "decode shift-tab");
        CHECK(elfo_input_parse_bytes(pgdn, sizeof(pgdn), &ev) == 4u && ev.kind == ELFO_KEY_PGDN,
              "decode pgdn");
        CHECK(elfo_input_parse_bytes(wheel, sizeof(wheel), &ev) == sizeof(wheel) &&
              ev.kind == ELFO_KEY_MOUSE_WHEEL_UP && ev.mouse_x == 10 && ev.mouse_y == 5,
              "decode SGR mouse wheel up");
        CHECK(elfo_input_parse_bytes(click, sizeof(click), &ev) == sizeof(click) &&
              ev.kind == ELFO_KEY_MOUSE_LEFT && ev.mouse_x == 12 && ev.mouse_y == 8,
              "decode SGR mouse left click");
        CHECK(elfo_input_parse_bytes(ctrlc, 1u, &ev) == 1u && ev.kind == ELFO_KEY_QUIT,
              "decode ctrl-c as quit");
    }

    /* 2. Layout math, resizing, and terminal-too-small check */
    {
        ElfoTuiState st;
        ElfoTuiLayout lay;
        elfo_tui_state_init(&st, 120, 40);
        elfo_tui_compute_layout(&st, &lay);
        CHECK(!lay.too_small && lay.left_w + lay.right_w == 120 && lay.top_h + lay.bottom_h == 38,
              "layout covers full 120x40 grid");

        int old_left = lay.left_w;
        ElfoInputEvent ev = { ELFO_KEY_CHAR, '+', 0, 0 };
        ElfoTuiDocument doc;
        elfo_tui_doc_init(&doc);
        CHECK(elfo_tui_handle_event(&doc, &st, &ev, NULL, NULL), "resize '+' handled");
        elfo_tui_compute_layout(&st, &lay);
        CHECK(lay.left_w > old_left, "resize '+' widens left pane");

        st.term_cols = 40;
        st.term_rows = 12;
        elfo_tui_compute_layout(&st, &lay);
        CHECK(lay.too_small, "detects terminal smaller than 64x18");
        elfo_tui_doc_free(&doc);
    }

    /* 3. Rendering all 6 views + Enter jump from Segments -> Hex + invalid ELF */
    {
        uint8_t elf_bytes[256];
        size_t sz = build_sample_elf(elf_bytes, sizeof(elf_bytes));
        static ElfoTuiDocument doc;
        elfo_tui_doc_init(&doc);
        CHECK(elfo_tui_doc_load_buffer(&doc, "sample.elf", elf_bytes, sz), "load valid sample ELF");
        CHECK(doc.status == ELFO_OK && doc.phdr_count == 2u, "TUI doc delegates directly to core parser");

        ElfoTuiState st;
        elfo_tui_state_init(&st, 100, 30);
        static char frame[65536];
        size_t flen = 0u;

        for (char k = '1'; k <= '6'; k++) {
            ElfoInputEvent ev = { ELFO_KEY_CHAR, k, 0, 0 };
            CHECK(elfo_tui_handle_event(&doc, &st, &ev, NULL, NULL), "view key accepted");
            CHECK(elfo_tui_render_frame(&doc, &st, frame, sizeof(frame), &flen) == 0 && flen > 100u,
                  "render succeeds for view");
        }

        CHECK(strstr(frame, "00000000: 7f 45 4c 46") != NULL, "hex view displays real ELF magic bytes");

        /* Jump from Segments -> Hex */
        st.active_view = ELFO_VIEW_SEGMENTS;
        st.selected_seg = 0u;
        ElfoInputEvent enter_ev = { ELFO_KEY_ENTER, 0, 0, 0 };
        CHECK(elfo_tui_handle_event(&doc, &st, &enter_ev, NULL, NULL), "Enter on segment jumps to Hex");
        CHECK(st.active_view == ELFO_VIEW_HEX && st.hex_offset == 0ULL, "Hex view active at segment offset");

        /* Sections Explorer View 3 render + selection + Enter -> Hex */
        st.active_view = ELFO_VIEW_SECTIONS;
        CHECK(elfo_tui_render_frame(&doc, &st, frame, sizeof(frame), &flen) == 0 &&
              strstr(frame, "Sections Explorer") != NULL,
              "Sections Explorer title renders");

        /* Real PIE fixture section, symbol & relocation decoding + Enter jump in TUI */
        static ElfoTuiDocument real_doc;
        elfo_tui_doc_init(&real_doc);
        if (elfo_tui_doc_load_file(&real_doc, "tests/fixtures/real_pie.elf", NULL)) {
            ElfoTuiState rst;
            elfo_tui_state_init(&rst, 110, 32);
            rst.active_view = ELFO_VIEW_SYMBOLS;
            CHECK(real_doc.sym_count > 5u && real_doc.reloc_count > 0u,
                  "TUI decoded real ELF symbols and relocations");
            CHECK(elfo_tui_render_frame(&real_doc, &rst, frame, sizeof(frame), &flen) == 0 &&
                  strstr(frame, "Symbols & Relocations") != NULL &&
                  strstr(frame, "SymTab=") != NULL,
                  "Symbols & Relocations view renders summary and symbols");
            ElfoInputEvent sev = { ELFO_KEY_CHAR, 's', 0, 0 };
            CHECK(elfo_tui_handle_event(&real_doc, &rst, &sev, NULL, NULL) && rst.sym_filter == 1,
                  "s key toggles to SYMBOLS ONLY filter");
            CHECK(elfo_tui_handle_event(&real_doc, &rst, &sev, NULL, NULL) && rst.sym_filter == 2,
                  "s key toggles to RELOCATIONS ONLY filter");
            CHECK(elfo_tui_render_frame(&real_doc, &rst, frame, sizeof(frame), &flen) == 0 &&
                  strstr(frame, "R_X86_64_") != NULL,
                  "Symbols & Relocations view renders x86-64 relocations");

            rst.active_view = ELFO_VIEW_SECTIONS;
            CHECK(real_doc.shdr_count > 5u, "TUI decoded real ELF section headers");
            CHECK(elfo_tui_render_frame(&real_doc, &rst, frame, sizeof(frame), &flen) == 0 &&
                  strstr(frame, "PROGBITS") != NULL,
                  "Sections Explorer renders decoded section table entries");
            size_t text_idx = 0u;
            for (size_t si = 0u; si < real_doc.shdr_count; si++) {
                if (strcmp(real_doc.shdrs[si].name, ".text") == 0) {
                    text_idx = si;
                    break;
                }
            }
            ElfoInputEvent down_ev = { ELFO_KEY_DOWN, 0, 0, 0 };
            for (size_t step = 0u; step < text_idx; step++) {
                (void)elfo_tui_handle_event(&real_doc, &rst, &down_ev, NULL, NULL);
            }
            CHECK(rst.selected_sec == text_idx, "Down key navigates to .text section");
            CHECK(elfo_tui_render_frame(&real_doc, &rst, frame, sizeof(frame), &flen) == 0 &&
                  strstr(frame, ".text") != NULL,
                  "Sections Explorer renders .text section name after scroll");
            CHECK(elfo_tui_handle_event(&real_doc, &rst, &enter_ev, NULL, NULL) &&
                  rst.active_view == ELFO_VIEW_HEX &&
                  rst.hex_offset == (real_doc.shdrs[text_idx].sh_offset & ~15ULL),
                  "Enter on .text section jumps Hex view to .text offset");

            /* Security Audit View 5 + 'f' severity filter */
            rst.active_view = ELFO_VIEW_SECURITY;
            CHECK(elfo_tui_render_frame(&real_doc, &rst, frame, sizeof(frame), &flen) == 0 &&
                  strstr(frame, "Security Audit") != NULL &&
                  strstr(frame, "Verdict:") != NULL &&
                  strstr(frame, "Mitigations:") != NULL,
                  "Security Audit view renders verdict and mitigations");
            ElfoInputEvent fev = { ELFO_KEY_CHAR, 'f', 0, 0 };
            CHECK(elfo_tui_handle_event(&real_doc, &rst, &fev, NULL, NULL) && rst.audit_min_sev == 1,
                  "f key cycles audit severity filter to LOW+");
            CHECK(elfo_tui_handle_event(&real_doc, &rst, &fev, NULL, NULL) && rst.audit_min_sev == 2,
                  "f key cycles audit severity filter to MEDIUM+");
        }
        elfo_tui_doc_free(&real_doc);

        /* Small terminal render */
        st.term_cols = 50;
        st.term_rows = 12;
        CHECK(elfo_tui_render_frame(&doc, &st, frame, sizeof(frame), &flen) == 0 &&
              strstr(frame, "terminal too small") != NULL,
              "small terminal shows clear fallback notice");

        /* Invalid ELF & load failure message */
        const uint8_t bad[16] = { 'N', 'O', 'P', 'E' };
        CHECK(elfo_tui_doc_load_buffer(&doc, "bad.elf", bad, sizeof(bad)), "load malformed buffer");
        CHECK(doc.status != ELFO_OK && doc.findings.error_count > 0u, "malformed buffer reports real findings");
        st.term_cols = 100;
        st.term_rows = 30;
        st.active_view = ELFO_VIEW_SECURITY;
        CHECK(elfo_tui_render_frame(&doc, &st, frame, sizeof(frame), &flen) == 0 &&
              strstr(frame, "ELFO-HDR-MAGIC") != NULL,
              "security view renders real ELFO-HDR-MAGIC finding");

        const uint8_t trunc[16] = { 0x7fu, 'E', 'L', 'F', 2u, 1u, 1u };
        CHECK(elfo_tui_doc_load_buffer(&doc, "trunc.elf", trunc, sizeof(trunc)), "load truncated ELF buffer");
        CHECK(elfo_tui_render_frame(&doc, &st, frame, sizeof(frame), &flen) == 0 &&
              strstr(frame, "ELFO-HDR-TRUNCATED") != NULL,
              "security view renders real ELFO-HDR-TRUNCATED finding");

        /* Prompt error handling */
        st.prompt_open = true;
        snprintf(st.prompt_buf, sizeof(st.prompt_buf), "/no/such/file.elf");
        st.prompt_len = strlen(st.prompt_buf);
        CHECK(elfo_tui_handle_event(&doc, &st, &enter_ev, stub_open_fail, NULL), "prompt enter handles error");
        CHECK(!st.prompt_open && strstr(st.status_msg, "Load failed:") != NULL, "status reflects open error");

        /* Quit key */
        ElfoInputEvent qev = { ELFO_KEY_CHAR, 'q', 0, 0 };
        CHECK(elfo_tui_handle_event(&doc, &st, &qev, NULL, NULL) && !st.running, "q stops controller");
        elfo_tui_doc_free(&doc);
    }

    if (g_fail > 0) {
        printf("test_tui: %d PASSED, %d FAILED\n", g_pass, g_fail);
        return 1;
    }
    printf("test_tui: ALL PASS (%d checks)\n", g_pass);
    return 0;
}
