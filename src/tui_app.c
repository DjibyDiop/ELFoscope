#include "elfo_tui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void safe_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

void elfo_tui_doc_init(ElfoTuiDocument *doc) {
    if (!doc) {
        return;
    }
    memset(doc, 0, sizeof(*doc));
    elfo_findings_init(&doc->findings, doc->findings_storage, ELFO_TUI_FINDINGS_CAP);
}

void elfo_tui_doc_free(ElfoTuiDocument *doc) {
    if (!doc) {
        return;
    }
    free(doc->owned_buf);
    doc->owned_buf = NULL;
    doc->file_size = 0u;
    doc->buf.data = NULL;
    doc->buf.size = 0u;
    doc->loaded = false;
}

static bool inspect_loaded_bytes(ElfoTuiDocument *doc,
                                 const char *label,
                                 const uint8_t *data,
                                 size_t size) {
    elfo_findings_init(&doc->findings, doc->findings_storage, ELFO_TUI_FINDINGS_CAP);
    memset(&doc->hdr, 0, sizeof(doc->hdr));
    memset(&doc->summary, 0, sizeof(doc->summary));
    memset(&doc->sec_summary, 0, sizeof(doc->sec_summary));
    memset(&doc->sym_summary, 0, sizeof(doc->sym_summary));
    doc->phdr_count = 0u;
    doc->shdr_count = 0u;
    doc->sym_count = 0u;
    doc->reloc_count = 0u;
    doc->load_error[0] = '\0';
    safe_copy(doc->path, sizeof(doc->path), label ? label : "<buffer>");

    (void)elfo_buf_init(&doc->buf, data, size);
    doc->file_size = size;
    doc->status = elfo_inspect_complete(&doc->buf,
                                        &doc->hdr,
                                        doc->phdrs,
                                        ELFO_MAX_SANE_PHNUM,
                                        &doc->phdr_count,
                                        &doc->summary,
                                        doc->shdrs,
                                        ELFO_TUI_MAX_SHDRS,
                                        &doc->shdr_count,
                                        &doc->sec_summary,
                                        doc->syms,
                                        ELFO_TUI_MAX_SYMS,
                                        &doc->sym_count,
                                        doc->relocs,
                                        ELFO_TUI_MAX_RELOCS,
                                        &doc->reloc_count,
                                        &doc->sym_summary,
                                        &doc->findings);
    doc->header_decoded = (size >= ELFO_EHDR64_SIZE) &&
                          (doc->hdr.ei_magic[0] == 0x7Fu) &&
                          (doc->hdr.ei_magic[1] == (uint8_t)'E') &&
                          (doc->hdr.ei_magic[2] == (uint8_t)'L') &&
                          (doc->hdr.ei_magic[3] == (uint8_t)'F') &&
                          (doc->hdr.ei_class == ELFO_ELFCLASS64) &&
                          (doc->hdr.ei_data == ELFO_ELFDATA2LSB);

    ElfoAuditInput ain;
    memset(&ain, 0, sizeof(ain));
    ain.buf = &doc->buf;
    ain.hdr = &doc->hdr;
    ain.header_decoded = doc->header_decoded;
    ain.phdrs = doc->phdrs;
    ain.phdr_count = doc->phdr_count;
    ain.prog_summary = &doc->summary;
    ain.shdrs = doc->shdrs;
    ain.shdr_count = doc->shdr_count;
    ain.sec_summary = &doc->sec_summary;
    ain.syms = doc->syms;
    ain.sym_count = doc->sym_count;
    ain.relocs = doc->relocs;
    ain.reloc_count = doc->reloc_count;
    ain.sym_summary = &doc->sym_summary;
    ain.parse_findings = &doc->findings;
    ain.parse_status = doc->status;
    (void)elfo_run_security_audit(&ain, NULL, &doc->audit,
                                  doc->audit_storage, ELFO_TUI_AUDIT_CAP);

    doc->loaded = true;
    return true;
}

bool elfo_tui_doc_load_buffer(ElfoTuiDocument *doc,
                              const char *label,
                              const uint8_t *data,
                              size_t size) {
    if (!doc || (!data && size > 0u)) {
        return false;
    }
    elfo_tui_doc_free(doc);
    uint8_t *copy = (uint8_t *)malloc(size > 0u ? size : 1u);
    if (!copy) {
        safe_copy(doc->load_error, sizeof(doc->load_error), "Out of memory");
        doc->loaded = true;
        return false;
    }
    if (size > 0u) {
        memcpy(copy, data, size);
    }
    doc->owned_buf = copy;
    return inspect_loaded_bytes(doc, label, doc->owned_buf, size);
}

bool elfo_tui_doc_load_file(ElfoTuiDocument *doc, const char *path, void *unused_ctx) {
    (void)unused_ctx;
    if (!doc || !path || path[0] == '\0') {
        return false;
    }

    uint64_t fsz = 0ULL;
    ElfoStatus st = elfo_file_query_size(path, &fsz);
    if (st != ELFO_OK) {
        snprintf(doc->load_error, sizeof(doc->load_error),
                 "Cannot query '%s': %s", path, elfo_status_str(st));
        safe_copy(doc->path, sizeof(doc->path), path);
        doc->loaded = true;
        return false;
    }
    if (fsz > ELFO_TUI_MAX_FILE_BYTES) {
        snprintf(doc->load_error, sizeof(doc->load_error),
                 "File exceeds limit (%llu bytes)", (unsigned long long)fsz);
        safe_copy(doc->path, sizeof(doc->path), path);
        doc->loaded = true;
        return false;
    }

    size_t alloc_sz = (fsz > 0ULL) ? (size_t)fsz : 1u;
    uint8_t *nbuf = (uint8_t *)malloc(alloc_sz);
    if (!nbuf) {
        safe_copy(doc->load_error, sizeof(doc->load_error), "Out of memory loading ELF");
        doc->loaded = true;
        return false;
    }

    size_t nread = 0u;
    st = elfo_file_read_bounded(path, nbuf, alloc_sz, &nread, NULL);
    if (st != ELFO_OK) {
        free(nbuf);
        snprintf(doc->load_error, sizeof(doc->load_error),
                 "Read error '%s': %s", path, elfo_status_str(st));
        safe_copy(doc->path, sizeof(doc->path), path);
        doc->loaded = true;
        return false;
    }

    elfo_tui_doc_free(doc);
    doc->owned_buf = nbuf;
    return inspect_loaded_bytes(doc, path, doc->owned_buf, nread);
}

void elfo_tui_state_init(ElfoTuiState *st, int cols, int rows) {
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->term_cols = (cols > 0) ? cols : 80;
    st->term_rows = (rows > 0) ? rows : 24;
    st->left_pct = 42;
    st->top_pct = 62;
    st->active_view = ELFO_VIEW_HEADER;
    st->focused_pane = ELFO_PANE_RIGHT;
    st->running = true;
    safe_copy(st->status_msg, sizeof(st->status_msg), "Ready");
}

void elfo_tui_compute_layout(const ElfoTuiState *st, ElfoTuiLayout *out_layout) {
    if (!st || !out_layout) {
        return;
    }
    memset(out_layout, 0, sizeof(*out_layout));
    if (st->term_cols < ELFO_TUI_MIN_COLS || st->term_rows < ELFO_TUI_MIN_ROWS) {
        out_layout->too_small = true;
        return;
    }

    int usable_h = st->term_rows - 2; /* top bar + bottom bar */
    int top_h = (usable_h * st->top_pct) / 100;
    if (top_h < 8) {
        top_h = 8;
    }
    if (usable_h - top_h < 5) {
        top_h = usable_h - 5;
    }

    int left_w = (st->term_cols * st->left_pct) / 100;
    if (left_w < 28) {
        left_w = 28;
    }
    if (st->term_cols - left_w < 32) {
        left_w = st->term_cols - 32;
    }

    out_layout->too_small = false;
    out_layout->left_w = left_w;
    out_layout->right_w = st->term_cols - left_w;
    out_layout->top_h = top_h;
    out_layout->bottom_h = usable_h - top_h;
}

static size_t audit_filtered_count(const ElfoTuiDocument *doc, int min_sev) {
    if (!doc || !doc->loaded) {
        return 0u;
    }
    size_t n = 0u;
    for (size_t i = 0u; i < doc->audit.count; i++) {
        if ((int)doc->audit.items[i].severity >= min_sev) {
            n++;
        }
    }
    return n;
}

static size_t view_max_items(const ElfoTuiDocument *doc, ElfoTuiView view) {
    if (!doc || !doc->loaded) {
        return 0u;
    }
    switch (view) {
    case ELFO_VIEW_HEADER:   return 8u;
    case ELFO_VIEW_SEGMENTS: return doc->phdr_count;
    case ELFO_VIEW_SECTIONS: return doc->shdr_count;
    case ELFO_VIEW_SYMBOLS:  return doc->sym_count + doc->reloc_count + 4u;
    case ELFO_VIEW_SECURITY: return doc->audit.count;
    case ELFO_VIEW_HEX:      return (doc->buf.size + 15u) / 16u;
    default:                 return 0u;
    }
}

static void scroll_view(const ElfoTuiDocument *doc, ElfoTuiState *st, int delta) {
    if (st->active_view == ELFO_VIEW_SEGMENTS) {
        if (doc->phdr_count == 0u) {
            return;
        }
        if (delta < 0) {
            size_t d = (size_t)(-delta);
            st->selected_seg = (st->selected_seg > d) ? (st->selected_seg - d) : 0u;
        } else if (delta > 0) {
            size_t d = (size_t)delta;
            size_t n = st->selected_seg + d;
            st->selected_seg = (n < doc->phdr_count) ? n : (doc->phdr_count - 1u);
        }
        if (st->selected_seg < st->scroll_y[ELFO_VIEW_SEGMENTS]) {
            st->scroll_y[ELFO_VIEW_SEGMENTS] = st->selected_seg;
        } else if (st->selected_seg >= st->scroll_y[ELFO_VIEW_SEGMENTS] + 6u) {
            st->scroll_y[ELFO_VIEW_SEGMENTS] = st->selected_seg - 5u;
        }
        return;
    }

    if (st->active_view == ELFO_VIEW_SECTIONS) {
        if (doc->shdr_count == 0u) {
            return;
        }
        if (delta < 0) {
            size_t d = (size_t)(-delta);
            st->selected_sec = (st->selected_sec > d) ? (st->selected_sec - d) : 0u;
        } else if (delta > 0) {
            size_t d = (size_t)delta;
            size_t n = st->selected_sec + d;
            st->selected_sec = (n < doc->shdr_count) ? n : (doc->shdr_count - 1u);
        }
        if (st->selected_sec < st->scroll_y[ELFO_VIEW_SECTIONS]) {
            st->scroll_y[ELFO_VIEW_SECTIONS] = st->selected_sec;
        } else if (st->selected_sec >= st->scroll_y[ELFO_VIEW_SECTIONS] + 6u) {
            st->scroll_y[ELFO_VIEW_SECTIONS] = st->selected_sec - 5u;
        }
        return;
    }

    if (st->active_view == ELFO_VIEW_SECURITY) {
        size_t acount = audit_filtered_count(doc, st->audit_min_sev);
        if (acount == 0u) {
            st->selected_audit = 0u;
            st->scroll_y[ELFO_VIEW_SECURITY] = 0u;
            return;
        }
        if (delta < 0) {
            size_t d = (size_t)(-delta);
            st->selected_audit = (st->selected_audit > d) ? (st->selected_audit - d) : 0u;
        } else if (delta > 0) {
            size_t d = (size_t)delta;
            size_t n = st->selected_audit + d;
            st->selected_audit = (n < acount) ? n : (acount - 1u);
        }
        if (st->selected_audit < st->scroll_y[ELFO_VIEW_SECURITY]) {
            st->scroll_y[ELFO_VIEW_SECURITY] = st->selected_audit;
        } else if (st->selected_audit >= st->scroll_y[ELFO_VIEW_SECURITY] + 5u) {
            st->scroll_y[ELFO_VIEW_SECURITY] = st->selected_audit - 4u;
        }
        return;
    }

    if (st->active_view == ELFO_VIEW_HEX) {
        uint64_t step = (uint64_t)((delta < 0) ? -delta : delta) * 16ULL;
        if (delta < 0) {
            st->hex_offset = (st->hex_offset > step) ? (st->hex_offset - step) : 0ULL;
        } else {
            uint64_t next = st->hex_offset + step;
            uint64_t max_off = (doc->buf.size > 0u) ? ((uint64_t)doc->buf.size - 1ULL) & ~15ULL : 0ULL;
            st->hex_offset = (next <= max_off) ? next : max_off;
        }
        return;
    }

    size_t max_n = view_max_items(doc, st->active_view);
    size_t cur = st->scroll_y[st->active_view];
    if (delta < 0) {
        size_t d = (size_t)(-delta);
        st->scroll_y[st->active_view] = (cur > d) ? (cur - d) : 0u;
    } else if (delta > 0 && max_n > 0u) {
        size_t next = cur + (size_t)delta;
        st->scroll_y[st->active_view] = (next < max_n) ? next : (max_n - 1u);
    }
}

bool elfo_tui_handle_event(ElfoTuiDocument *doc,
                           ElfoTuiState *st,
                           const ElfoInputEvent *ev,
                           ElfoTuiOpenFileFn open_fn,
                           void *open_ctx) {
    if (!doc || !st || !ev) {
        return false;
    }

    if (ev->kind == ELFO_KEY_QUIT) {
        st->running = false;
        return true;
    }
    if (ev->kind == ELFO_KEY_RESIZE) {
        return true;
    }

    if (st->prompt_open) {
        if (ev->kind == ELFO_KEY_ESC) {
            st->prompt_open = false;
            safe_copy(st->status_msg, sizeof(st->status_msg), "Open cancelled");
            return true;
        }
        if (ev->kind == ELFO_KEY_BACKSPACE) {
            if (st->prompt_len > 0u) {
                st->prompt_buf[--st->prompt_len] = '\0';
            }
            return true;
        }
        if (ev->kind == ELFO_KEY_ENTER) {
            st->prompt_open = false;
            if (st->prompt_len > 0u && open_fn) {
                if (open_fn(doc, st->prompt_buf, open_ctx)) {
                    st->selected_seg = 0u;
                    st->selected_sec = 0u;
                    st->selected_audit = 0u;
                    st->hex_offset = 0ULL;
                    memset(st->scroll_y, 0, sizeof(st->scroll_y));
                    snprintf(st->status_msg, sizeof(st->status_msg), "Loaded %.145s", doc->path);
                } else {
                    snprintf(st->status_msg, sizeof(st->status_msg), "Load failed: %.140s", doc->load_error);
                }
            }
            return true;
        }
        if (ev->kind == ELFO_KEY_CHAR && st->prompt_len + 1u < sizeof(st->prompt_buf)) {
            st->prompt_buf[st->prompt_len++] = ev->ch;
            st->prompt_buf[st->prompt_len] = '\0';
            return true;
        }
        return false;
    }

    switch (ev->kind) {
    case ELFO_KEY_TAB:
        st->focused_pane = (ElfoTuiPane)(((int)st->focused_pane + 1) % ELFO_PANE_COUNT);
        return true;
    case ELFO_KEY_SHIFT_TAB:
        st->focused_pane = (ElfoTuiPane)(((int)st->focused_pane + ELFO_PANE_COUNT - 1) % ELFO_PANE_COUNT);
        return true;
    case ELFO_KEY_UP:
        scroll_view(doc, st, -1);
        return true;
    case ELFO_KEY_DOWN:
        scroll_view(doc, st, 1);
        return true;
    case ELFO_KEY_PGUP:
        scroll_view(doc, st, -8);
        return true;
    case ELFO_KEY_PGDN:
        scroll_view(doc, st, 8);
        return true;
    case ELFO_KEY_HOME:
        st->scroll_y[st->active_view] = 0u;
        st->selected_seg = 0u;
        st->selected_sec = 0u;
        st->selected_audit = 0u;
        st->hex_offset = 0ULL;
        return true;
    case ELFO_KEY_END:
        if (st->active_view == ELFO_VIEW_SEGMENTS && doc->phdr_count > 0u) {
            st->selected_seg = doc->phdr_count - 1u;
        } else if (st->active_view == ELFO_VIEW_SECTIONS && doc->shdr_count > 0u) {
            st->selected_sec = doc->shdr_count - 1u;
            if (st->selected_sec >= 6u) {
                st->scroll_y[ELFO_VIEW_SECTIONS] = st->selected_sec - 5u;
            }
        } else if (st->active_view == ELFO_VIEW_SECURITY) {
            size_t acount = audit_filtered_count(doc, st->audit_min_sev);
            if (acount > 0u) {
                st->selected_audit = acount - 1u;
                if (st->selected_audit >= 5u) {
                    st->scroll_y[ELFO_VIEW_SECURITY] = st->selected_audit - 4u;
                }
            }
        } else if (st->active_view == ELFO_VIEW_HEX && doc->buf.size > 0u) {
            st->hex_offset = ((uint64_t)doc->buf.size - 1ULL) & ~15ULL;
        }
        return true;
    case ELFO_KEY_ENTER:
        if (st->active_view == ELFO_VIEW_SEGMENTS && st->selected_seg < doc->phdr_count) {
            uint64_t seg_off = doc->phdrs[st->selected_seg].p_offset;
            st->hex_offset = seg_off & ~15ULL;
            st->active_view = ELFO_VIEW_HEX;
            st->focused_pane = ELFO_PANE_RIGHT;
            snprintf(st->status_msg, sizeof(st->status_msg),
                     "Hex jumped to seg #%u offset 0x%llx",
                     doc->phdrs[st->selected_seg].index,
                     (unsigned long long)seg_off);
            return true;
        }
        if (st->active_view == ELFO_VIEW_SECTIONS && st->selected_sec < doc->shdr_count) {
            const ElfoShdr *sec = &doc->shdrs[st->selected_sec];
            if (sec->sh_type == ELFO_SHT_NOBITS || sec->sh_type == ELFO_SHT_NULL) {
                snprintf(st->status_msg, sizeof(st->status_msg),
                         "Section #%u (%.24s) %s has no file bytes",
                         sec->index, sec->name[0] ? sec->name : "<none>",
                         elfo_shtype_str(sec->sh_type));
                return true;
            }
            st->hex_offset = sec->sh_offset & ~15ULL;
            st->active_view = ELFO_VIEW_HEX;
            st->focused_pane = ELFO_PANE_RIGHT;
            snprintf(st->status_msg, sizeof(st->status_msg),
                     "Hex jumped to sec #%u (%.24s) offset 0x%llx",
                     sec->index, sec->name[0] ? sec->name : "<none>",
                     (unsigned long long)sec->sh_offset);
            return true;
        }
        return false;
    case ELFO_KEY_MOUSE_WHEEL_UP:
        scroll_view(doc, st, -3);
        return true;
    case ELFO_KEY_MOUSE_WHEEL_DOWN:
        scroll_view(doc, st, 3);
        return true;
    case ELFO_KEY_MOUSE_LEFT: {
        ElfoTuiLayout lay;
        elfo_tui_compute_layout(st, &lay);
        if (!lay.too_small) {
            if (ev->mouse_y >= 2 + lay.top_h) {
                st->focused_pane = ELFO_PANE_BOTTOM;
            } else if (ev->mouse_x <= lay.left_w) {
                st->focused_pane = ELFO_PANE_LEFT;
            } else {
                st->focused_pane = ELFO_PANE_RIGHT;
            }
            return true;
        }
        return false;
    }
    case ELFO_KEY_CHAR:
        switch (ev->ch) {
        case 'q':
        case 'Q':
            st->running = false;
            return true;
        case '1': st->active_view = ELFO_VIEW_HEADER;   st->focused_pane = ELFO_PANE_RIGHT; return true;
        case '2': st->active_view = ELFO_VIEW_SEGMENTS; st->focused_pane = ELFO_PANE_RIGHT; return true;
        case '3': st->active_view = ELFO_VIEW_SECTIONS; st->focused_pane = ELFO_PANE_RIGHT; return true;
        case '4': st->active_view = ELFO_VIEW_SYMBOLS;  st->focused_pane = ELFO_PANE_RIGHT; return true;
        case '5': st->active_view = ELFO_VIEW_SECURITY; st->focused_pane = ELFO_PANE_RIGHT; return true;
        case '6': st->active_view = ELFO_VIEW_HEX;      st->focused_pane = ELFO_PANE_RIGHT; return true;
        case 's':
        case 'S':
            if (st->active_view != ELFO_VIEW_SYMBOLS) {
                st->active_view = ELFO_VIEW_SYMBOLS;
                st->focused_pane = ELFO_PANE_RIGHT;
            } else {
                st->sym_filter = (st->sym_filter + 1) % 3;
                st->scroll_y[ELFO_VIEW_SYMBOLS] = 0u;
            }
            if (st->sym_filter == 0) {
                safe_copy(st->status_msg, sizeof(st->status_msg), "Symbols view: ALL (symbols + relocations)");
            } else if (st->sym_filter == 1) {
                safe_copy(st->status_msg, sizeof(st->status_msg), "Symbols view: SYMBOLS ONLY");
            } else {
                safe_copy(st->status_msg, sizeof(st->status_msg), "Symbols view: RELOCATIONS ONLY");
            }
            return true;
        case 'f':
        case 'F':
            if (st->active_view != ELFO_VIEW_SECURITY) {
                st->active_view = ELFO_VIEW_SECURITY;
                st->focused_pane = ELFO_PANE_RIGHT;
            } else {
                st->audit_min_sev = (st->audit_min_sev + 1) % 5;
                st->selected_audit = 0u;
                st->scroll_y[ELFO_VIEW_SECURITY] = 0u;
            }
            snprintf(st->status_msg, sizeof(st->status_msg),
                     "Audit filter: %s+",
                     elfo_audit_severity_str((ElfoAuditSeverity)st->audit_min_sev));
            return true;
        case 'j':
            scroll_view(doc, st, 1);
            return true;
        case 'k':
            scroll_view(doc, st, -1);
            return true;
        case '[':
        case '-':
            if (st->left_pct > 25) st->left_pct -= 3;
            return true;
        case ']':
        case '+':
        case '=':
            if (st->left_pct < 70) st->left_pct += 3;
            return true;
        case '<':
            if (st->top_pct > 40) st->top_pct -= 4;
            return true;
        case '>':
            if (st->top_pct < 78) st->top_pct += 4;
            return true;
        case 'o':
        case 'O':
            st->prompt_open = true;
            st->prompt_buf[0] = '\0';
            st->prompt_len = 0u;
            return true;
        case '?':
            st->show_help = !st->show_help;
            return true;
        default:
            break;
        }
        break;
    default:
        break;
    }
    return false;
}

static void render_plain_fallback(FILE *out, const ElfoTuiDocument *doc) {
    fprintf(out, "ELFoscope %s (plain-text fallback)\n", ELFOSCOPE_VERSION_STRING);
    if (!doc || !doc->loaded) {
        fprintf(out, "No file loaded.\n");
        return;
    }
    if (doc->load_error[0] != '\0') {
        fprintf(out, "Load error: %s\n", doc->load_error);
        return;
    }
    fprintf(out, "File     : %s (%zu bytes)\n", doc->path, doc->file_size);
    fprintf(out, "Status   : %s\n", elfo_status_str(doc->status));
    if (doc->header_decoded) {
        fprintf(out, "Class    : %s | Type/Arch: %s / %s | Entry=0x%llx | Phdrs=%u | Shdrs=%u\n",
                elfo_class_str(doc->hdr.ei_class),
                elfo_type_str(doc->hdr.e_type),
                elfo_machine_str(doc->hdr.e_machine),
                (unsigned long long)doc->hdr.e_entry,
                doc->hdr.e_phnum,
                doc->hdr.e_shnum);
    }
    for (size_t i = 0u; i < doc->phdr_count; i++) {
        const ElfoPhdr *p = &doc->phdrs[i];
        char flg[4];
        elfo_pflags_str(p->p_flags, flg);
        fprintf(out, "  Phdr[%u] %-14s %s off=0x%llx vaddr=0x%llx fsz=0x%llx msz=0x%llx\n",
                p->index, elfo_ptype_str(p->p_type), flg,
                (unsigned long long)p->p_offset,
                (unsigned long long)p->p_vaddr,
                (unsigned long long)p->p_filesz,
                (unsigned long long)p->p_memsz);
    }
    fprintf(out, "Symbols  : symtab=%u dynsym=%u def=%u undef=%u | relocs: RELA=%u REL=%u\n",
            doc->sym_summary.symtab_count, doc->sym_summary.dynsym_count,
            doc->sym_summary.defined_count, doc->sym_summary.undef_count,
            doc->sym_summary.rela_count, doc->sym_summary.rel_count);
    fprintf(out, "Findings : %zu error(s), %zu security, %zu warning(s)\n",
            doc->findings.error_count, doc->findings.security_count,
            doc->findings.warn_count);
    fprintf(out, "Audit    : verdict=%s risk=%u/100 (CRIT=%zu HIGH=%zu MED=%zu LOW=%zu INFO=%zu)\n",
            elfo_audit_verdict_str(doc->audit.verdict), doc->audit.risk_score,
            doc->audit.counts[ELFO_AUDIT_SEV_CRIT], doc->audit.counts[ELFO_AUDIT_SEV_HIGH],
            doc->audit.counts[ELFO_AUDIT_SEV_MED], doc->audit.counts[ELFO_AUDIT_SEV_LOW],
            doc->audit.counts[ELFO_AUDIT_SEV_INFO]);
    for (size_t i = 0u; i < doc->findings.count; i++) {
        const ElfoFinding *f = &doc->findings.items[i];
        fprintf(out, "  - [%s] %s: %s\n",
                elfo_severity_str(f->severity), f->code, f->message);
    }
}

int elfo_tui_run(const char *initial_path, bool force_text_fallback) {
    static ElfoTuiDocument doc;
    elfo_tui_doc_init(&doc);
    if (initial_path && initial_path[0] != '\0') {
        (void)elfo_tui_doc_load_file(&doc, initial_path, NULL);
    }

    if (force_text_fallback || !elfo_term_is_tty()) {
        render_plain_fallback(stdout, &doc);
        int rc = (doc.load_error[0] != '\0' || doc.status != ELFO_OK ||
                  doc.findings.error_count > 0u || doc.findings.security_count > 0u)
                 ? 1
                 : 0;
        elfo_tui_doc_free(&doc);
        return rc;
    }

    ElfoTermCaps caps;
    if (elfo_term_enter(&caps) != 0) {
        render_plain_fallback(stdout, &doc);
        elfo_tui_doc_free(&doc);
        return 0;
    }

    ElfoTuiState st;
    elfo_tui_state_init(&st, caps.cols, caps.rows);

    static char frame_buf[65536];
    bool dirty = true;

    while (st.running && !elfo_term_interrupted()) {
        int ncols = 0, nrows = 0;
        if (elfo_term_consume_resize(&ncols, &nrows)) {
            st.term_cols = ncols;
            st.term_rows = nrows;
            dirty = true;
        }
        if (dirty) {
            size_t flen = 0u;
            if (elfo_tui_render_frame(&doc, &st, frame_buf, sizeof(frame_buf), &flen) == 0) {
                (void)elfo_term_write_str(frame_buf, flen);
            }
            dirty = false;
        }

        ElfoInputEvent ev;
        int pr = elfo_term_poll_event(100, &ev);
        if (pr < 0) {
            break;
        }
        if (pr > 0) {
            if (ev.kind == ELFO_KEY_RESIZE) {
                if (elfo_term_get_size(&ncols, &nrows)) {
                    st.term_cols = ncols;
                    st.term_rows = nrows;
                }
                dirty = true;
            } else if (elfo_tui_handle_event(&doc, &st, &ev, elfo_tui_doc_load_file, NULL)) {
                dirty = true;
            }
        }
    }

    elfo_term_leave();
    elfo_tui_doc_free(&doc);
    return 0;
}
