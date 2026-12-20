#include "elfo_tui.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char  *buf;
    size_t cap;
    size_t len;
} FbWriter;

static void fb_append_n(FbWriter *w, const char *s, size_t n) {
    if (!w || !w->buf || w->len >= w->cap || n == 0u) {
        return;
    }
    size_t avail = w->cap - 1u - w->len;
    size_t copy_n = (n < avail) ? n : avail;
    memcpy(w->buf + w->len, s, copy_n);
    w->len += copy_n;
    w->buf[w->len] = '\0';
}

static void fb_append(FbWriter *w, const char *s) {
    if (s) {
        fb_append_n(w, s, strlen(s));
    }
}

static void fb_printf(FbWriter *w, const char *fmt, ...) {
    if (!w || !w->buf || w->len + 1u >= w->cap) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    int rc = vsnprintf(w->buf + w->len, w->cap - w->len, fmt, ap);
    va_end(ap);
    if (rc > 0) {
        size_t adv = (size_t)rc;
        if (w->len + adv >= w->cap) {
            w->len = w->cap - 1u;
        } else {
            w->len += adv;
        }
    }
}

static void fb_move(FbWriter *w, int row, int col) {
    fb_printf(w, "\x1b[%d;%dH", row, col);
}

static void fb_write_padded(FbWriter *w, int row, int col, int width, const char *text) {
    if (width <= 0) {
        return;
    }
    fb_move(w, row, col);
    size_t slen = text ? strlen(text) : 0u;
    int print_n = ((int)slen > width) ? width : (int)slen;
    if (print_n > 0) {
        fb_append_n(w, text, (size_t)print_n);
    }
    for (int i = print_n; i < width; i++) {
        fb_append_n(w, " ", 1u);
    }
}

static void draw_box(FbWriter *w,
                     int r,
                     int c,
                     int height,
                     int width,
                     const char *title,
                     bool focused) {
    if (height < 2 || width < 4) {
        return;
    }
    const char *bcol = focused ? "\x1b[1;36m" : "\x1b[90m";
    fb_append(w, bcol);

    /* Top border */
    fb_move(w, r, c);
    fb_append(w, "+");
    size_t tlen = title ? strlen(title) : 0u;
    int inner = width - 2;
    int tprint = 0;
    if (tlen > 0u && inner >= 4) {
        fb_append(w, "-");
        fb_append(w, focused ? "\x1b[1;37m" : "\x1b[37m");
        int max_t = inner - 2;
        tprint = ((int)tlen > max_t) ? max_t : (int)tlen;
        fb_append_n(w, title, (size_t)tprint);
        fb_append(w, bcol);
        tprint += 1;
    }
    for (int i = tprint; i < inner; i++) {
        fb_append(w, "-");
    }
    fb_append(w, "+");

    /* Side borders */
    for (int y = 1; y < height - 1; y++) {
        fb_move(w, r + y, c);
        fb_append(w, "|");
        fb_move(w, r + y, c + width - 1);
        fb_append(w, "|");
    }

    /* Bottom border */
    fb_move(w, r + height - 1, c);
    fb_append(w, "+");
    for (int i = 0; i < inner; i++) {
        fb_append(w, "-");
    }
    fb_append(w, "+\x1b[0m");
}

static void render_left_overview(FbWriter *w,
                                 const ElfoTuiDocument *doc,
                                 const ElfoTuiState *st,
                                 int r,
                                 int c,
                                 int h,
                                 int width) {
    char title[64];
    snprintf(title, sizeof(title), "[ Header & Overview ]");
    draw_box(w, r, c, h, width, title, st->focused_pane == ELFO_PANE_LEFT);

    int inner_w = width - 2;
    int inner_h = h - 2;
    int row = 0;
    char line[256];

    if (!doc || !doc->loaded) {
        snprintf(line, sizeof(line), "No file loaded. Press 'o' to open ELF.");
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
    } else if (doc->load_error[0] != '\0') {
        fb_append(w, "\x1b[1;31m");
        snprintf(line, sizeof(line), "LOAD ERROR: %s", doc->load_error);
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
        fb_append(w, "\x1b[0m");
    } else {
        const char *st_col = (doc->status == ELFO_OK && doc->findings.error_count == 0u &&
                              doc->findings.security_count == 0u)
                             ? "\x1b[32m"
                             : "\x1b[31m";
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
        fb_move(w, r + row, c + 1);
        fb_printf(w, "Status : %s%.*s\x1b[0m", st_col,
                  inner_w > 10 ? inner_w - 10 : 1, elfo_status_str(doc->status));

        if (row < inner_h) {
            snprintf(line, sizeof(line), "Size   : %zu bytes (%zu findings)",
                     doc->file_size, doc->findings.count);
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
        }
        if (doc->header_decoded) {
            const ElfoHeader *eh = &doc->hdr;
            const char *fields[10];
            char bufs[10][128];
            snprintf(bufs[0], sizeof(bufs[0]), "Class  : %s", elfo_class_str(eh->ei_class));
            snprintf(bufs[1], sizeof(bufs[1]), "Data   : %s", elfo_data_str(eh->ei_data));
            snprintf(bufs[2], sizeof(bufs[2]), "OS/ABI : %s (v%u)",
                     elfo_osabi_str(eh->ei_osabi), eh->ei_abiversion);
            snprintf(bufs[3], sizeof(bufs[3]), "Type   : %s", elfo_type_str(eh->e_type));
            snprintf(bufs[4], sizeof(bufs[4]), "Machine: %s", elfo_machine_str(eh->e_machine));
            snprintf(bufs[5], sizeof(bufs[5]), "Entry  : 0x%016llx", (unsigned long long)eh->e_entry);
            snprintf(bufs[6], sizeof(bufs[6]), "Phdrs  : %u @ 0x%llx (%u B)",
                     eh->e_phnum, (unsigned long long)eh->e_phoff, eh->e_phentsize);
            snprintf(bufs[7], sizeof(bufs[7]), "Shdrs  : %u @ 0x%llx (str=%u)",
                     doc->sec_summary.effective_shnum > 0u ? doc->sec_summary.effective_shnum : eh->e_shnum,
                     (unsigned long long)eh->e_shoff,
                     doc->sec_summary.effective_shstrndx);
            snprintf(bufs[8], sizeof(bufs[8]), "Syms   : %zu (%u dyn) | Relocs: %zu",
                     doc->sym_count, doc->sym_summary.dynsym_count, doc->reloc_count);
            snprintf(bufs[9], sizeof(bufs[9]), "SecCnt : err=%zu sec=%zu warn=%zu",
                     doc->findings.error_count, doc->findings.security_count,
                     doc->findings.warn_count);
            for (int k = 0; k < 10 && row < inner_h; k++) {
                fields[k] = bufs[k];
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, fields[k]);
            }
        } else {
            snprintf(line, sizeof(line), "ELF64 header could not be decoded.");
            if (row < inner_h) {
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
            }
        }
    }

    while (row < inner_h) {
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
    }
}

static void render_right_detail(FbWriter *w,
                                const ElfoTuiDocument *doc,
                                const ElfoTuiState *st,
                                int r,
                                int c,
                                int h,
                                int width) {
    static const char *const view_titles[ELFO_VIEW_COUNT] = {
        "[ 1:Header Detail ]",
        "[ 2:Segments (PT_LOAD/Phdr) ]",
        "[ 3:Sections Explorer (Shdr) ]",
        "[ 4:Symbols & Relocations ]",
        "[ 5:Security Audit ]",
        "[ 6:Hex View ]"
    };
    draw_box(w, r, c, h, width, view_titles[st->active_view],
             st->focused_pane == ELFO_PANE_RIGHT);

    int inner_w = width - 2;
    int inner_h = h - 2;
    int row = 0;
    char line[256];

    if (!doc || !doc->loaded || doc->load_error[0] != '\0') {
        snprintf(line, sizeof(line), "%s",
                 (doc && doc->load_error[0] != '\0') ? doc->load_error : "No binary open.");
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
        while (row < inner_h) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
        }
        return;
    }

    if (st->active_view == ELFO_VIEW_HEADER) {
        if (!doc->header_decoded) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                            "Header missing or invalid ELF64/LE.");
        } else {
            const ElfoHeader *eh = &doc->hdr;
            char rows_txt[8][128];
            snprintf(rows_txt[0], sizeof(rows_txt[0]),
                     "e_ident   : %02x %02x %02x %02x class=%u data=%u ver=%u",
                     eh->ei_magic[0], eh->ei_magic[1], eh->ei_magic[2], eh->ei_magic[3],
                     eh->ei_class, eh->ei_data, eh->ei_version);
            snprintf(rows_txt[1], sizeof(rows_txt[1]),
                     "e_version : %u | e_flags : 0x%08x | e_ehsize : %u",
                     eh->e_version, eh->e_flags, eh->e_ehsize);
            snprintf(rows_txt[2], sizeof(rows_txt[2]),
                     "e_entry   : 0x%016llx | entry_in_exec_load : %s",
                     (unsigned long long)eh->e_entry,
                     doc->summary.entry_in_exec_load ? "yes" : "no");
            snprintf(rows_txt[3], sizeof(rows_txt[3]),
                     "PT_LOAD   : %u | W^X=%u | Exec=%u | VA-ovl=%u | File-ovl=%u",
                     doc->summary.load_count, doc->summary.wx_count,
                     doc->summary.exec_count, doc->summary.overlap_va_count,
                     doc->summary.overlap_file_count);
            snprintf(rows_txt[4], sizeof(rows_txt[4]),
                     "VA Bounds : 0x%llx .. 0x%llx",
                     (unsigned long long)doc->summary.min_vaddr,
                     (unsigned long long)doc->summary.max_vaddr);
            snprintf(rows_txt[5], sizeof(rows_txt[5]),
                     "Metadata  : INTERP=%s DYNAMIC=%s RELRO=%s",
                     doc->summary.has_interp ? "yes" : "no",
                     doc->summary.has_dynamic ? "yes" : "no",
                     doc->summary.has_gnu_relro ? "yes" : "no");
            snprintf(rows_txt[6], sizeof(rows_txt[6]),
                     "GNU_STACK : present=%s executable=%s",
                     doc->summary.has_gnu_stack ? "yes" : "no",
                     doc->summary.gnu_stack_exec ? "YES (RWX RISK)" : "no");
            snprintf(rows_txt[7], sizeof(rows_txt[7]),
                     "Tip       : Keys 1-6 switch views, s filters Sym/Rel, Tab=Pane, +/-=Resize");
            size_t start = st->scroll_y[ELFO_VIEW_HEADER];
            for (size_t i = start; i < 8u && row < inner_h; i++) {
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, rows_txt[i]);
            }
        }
    } else if (st->active_view == ELFO_VIEW_SEGMENTS) {
        if (doc->phdr_count == 0u) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "No program headers decoded.");
        } else {
            snprintf(line, sizeof(line), "#   TYPE           FLG OFFSET     VADDR              FILESZ     MEMSZ");
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
            size_t start = st->scroll_y[ELFO_VIEW_SEGMENTS];
            for (size_t i = start; i < doc->phdr_count && row < inner_h; i++) {
                const ElfoPhdr *p = &doc->phdrs[i];
                char flg[4];
                elfo_pflags_str(p->p_flags, flg);
                snprintf(line, sizeof(line), "%-3u %-14s %s 0x%08llx 0x%016llx 0x%08llx 0x%08llx",
                         p->index, elfo_ptype_str(p->p_type), flg,
                         (unsigned long long)p->p_offset,
                         (unsigned long long)p->p_vaddr,
                         (unsigned long long)p->p_filesz,
                         (unsigned long long)p->p_memsz);
                if (i == st->selected_seg) {
                    fb_append(w, "\x1b[7m");
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                    fb_append(w, "\x1b[0m");
                } else {
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                }
            }
        }
    } else if (st->active_view == ELFO_VIEW_SECTIONS) {
        if (!doc->header_decoded) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                            "ELF64 header unavailable.");
        } else if (doc->shdr_count == 0u) {
            snprintf(line, sizeof(line),
                     "No section headers decoded (e_shoff=0x%llx, e_shnum=%u).",
                     (unsigned long long)doc->hdr.e_shoff, doc->hdr.e_shnum);
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
        } else {
            snprintf(line, sizeof(line),
                     "#   NAME              TYPE          FLG     OFFSET     ADDR               SIZE       LK");
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
            size_t start = st->scroll_y[ELFO_VIEW_SECTIONS];
            for (size_t i = start; i < doc->shdr_count && row < inner_h; i++) {
                const ElfoShdr *s = &doc->shdrs[i];
                char flg[8];
                elfo_shflags_str(s->sh_flags, flg);
                snprintf(line, sizeof(line),
                         "%-3u %-17.17s %-13.13s %-7s 0x%08llx 0x%016llx 0x%08llx %u",
                         s->index,
                         s->name[0] ? s->name : "<unnamed>",
                         elfo_shtype_str(s->sh_type),
                         flg,
                         (unsigned long long)s->sh_offset,
                         (unsigned long long)s->sh_addr,
                         (unsigned long long)s->sh_size,
                         s->sh_link);
                if (i == st->selected_sec) {
                    fb_append(w, "\x1b[7m");
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                    fb_append(w, "\x1b[0m");
                } else {
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                }
            }
        }
    } else if (st->active_view == ELFO_VIEW_SYMBOLS) {
        const char *flt_name = (st->sym_filter == 1) ? "SYMS" :
                               (st->sym_filter == 2) ? "RELOCS" : "ALL";
        snprintf(line, sizeof(line),
                 "SymTab=%u DynSym=%u Def=%u Und=%u | RELA=%u REL=%u Unres=%u [s:%s]",
                 doc->sym_summary.symtab_count, doc->sym_summary.dynsym_count,
                 doc->sym_summary.defined_count, doc->sym_summary.undef_count,
                 doc->sym_summary.rela_count, doc->sym_summary.rel_count,
                 doc->sym_summary.unresolved_reloc_count, flt_name);
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);

        size_t skip = st->scroll_y[ELFO_VIEW_SYMBOLS];
        size_t vrow = 0u;

        if ((st->sym_filter == 0 || st->sym_filter == 1) && row < inner_h) {
            if (vrow >= skip && row < inner_h) {
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                                "SYM  TBL  BIND   TYPE     VIS     NDX  VALUE              SIZE   NAME");
            }
            vrow++;
            if (doc->sym_count == 0u) {
                if (vrow >= skip && row < inner_h) {
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "  (no symbols)");
                }
                vrow++;
            } else {
                for (size_t i = 0u; i < doc->sym_count && row < inner_h; i++) {
                    if (vrow >= skip) {
                        const ElfoSym *sym = &doc->syms[i];
                        char ndx_s[12];
                        if (sym->st_shndx == ELFO_SHN_UNDEF) snprintf(ndx_s, sizeof(ndx_s), "UND");
                        else if (sym->st_shndx == ELFO_SHN_ABS) snprintf(ndx_s, sizeof(ndx_s), "ABS");
                        else if (sym->st_shndx == ELFO_SHN_COMMON) snprintf(ndx_s, sizeof(ndx_s), "COM");
                        else snprintf(ndx_s, sizeof(ndx_s), "%u", sym->resolved_shndx);
                        snprintf(line, sizeof(line),
                                 "%-4u %-4s %-6s %-8s %-7s %-4s 0x%016llx %-6llu %.64s",
                                 sym->index,
                                 sym->is_dynamic ? "DYN" : "SYM",
                                 elfo_sym_bind_str(sym->bind),
                                 elfo_sym_type_str(sym->type),
                                 elfo_sym_vis_str(sym->visibility),
                                 ndx_s,
                                 (unsigned long long)sym->st_value,
                                 (unsigned long long)sym->st_size,
                                 sym->name[0] ? sym->name : "<none>");
                        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                    }
                    vrow++;
                }
            }
        }

        if ((st->sym_filter == 0 || st->sym_filter == 2) && row < inner_h) {
            if (vrow >= skip && row < inner_h) {
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                                "REL  SECTION          OFFSET             TYPE                 SYM  ADDEND    SYMBOL");
            }
            vrow++;
            if (doc->reloc_count == 0u) {
                if (vrow >= skip && row < inner_h) {
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "  (no relocations)");
                }
                vrow++;
            } else {
                for (size_t i = 0u; i < doc->reloc_count && row < inner_h; i++) {
                    if (vrow >= skip) {
                        const ElfoReloc *rel = &doc->relocs[i];
                        snprintf(line, sizeof(line),
                                 "%-4u %-16.16s 0x%016llx %-20.20s %-4u %-9lld %.48s",
                                 rel->index,
                                 rel->section_name[0] ? rel->section_name : "<reloc>",
                                 (unsigned long long)rel->r_offset,
                                 elfo_x86_64_reloc_str(rel->r_type),
                                 rel->sym_idx,
                                 (long long)rel->r_addend,
                                 rel->sym_name[0] ? rel->sym_name : "<none>");
                        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
                    }
                    vrow++;
                }
            }
        }
    } else if (st->active_view == ELFO_VIEW_SECURITY) {
        const char *verdict_col = (doc->audit.verdict == ELFO_AUDIT_VERDICT_PASS) ? "\x1b[32m" :
                                  (doc->audit.verdict == ELFO_AUDIT_VERDICT_WARN) ? "\x1b[33m" :
                                                                                    "\x1b[1;31m";
        const char *relro_str = !doc->audit.has_dynamic ? "N/A" :
                                (doc->audit.has_gnu_relro && doc->audit.has_bind_now) ? "FULL" :
                                (doc->audit.has_gnu_relro) ? "PARTIAL" : "NONE";
        const char *flt_sev = elfo_audit_severity_str((ElfoAuditSeverity)st->audit_min_sev);

        if (row < inner_h) {
            fb_move(w, r + 1 + row, c + 1);
            char vbuf[256];
            snprintf(vbuf, sizeof(vbuf),
                     "Verdict: %s%-4s\x1b[0m | Risk:%3u/100 | C:%zu H:%zu M:%zu L:%zu I:%zu | [f:%s+]",
                     verdict_col, elfo_audit_verdict_str(doc->audit.verdict),
                     doc->audit.risk_score,
                     doc->audit.counts[ELFO_AUDIT_SEV_CRIT],
                     doc->audit.counts[ELFO_AUDIT_SEV_HIGH],
                     doc->audit.counts[ELFO_AUDIT_SEV_MED],
                     doc->audit.counts[ELFO_AUDIT_SEV_LOW],
                     doc->audit.counts[ELFO_AUDIT_SEV_INFO],
                     flt_sev);
            /* Write plain-width header and overlay colored verdict cleanly */
            char plain_hdr[256];
            snprintf(plain_hdr, sizeof(plain_hdr),
                     "Verdict: %-4s | Risk:%3u/100 | C:%zu H:%zu M:%zu L:%zu I:%zu | [f:%s+]",
                     elfo_audit_verdict_str(doc->audit.verdict),
                     doc->audit.risk_score,
                     doc->audit.counts[ELFO_AUDIT_SEV_CRIT],
                     doc->audit.counts[ELFO_AUDIT_SEV_HIGH],
                     doc->audit.counts[ELFO_AUDIT_SEV_MED],
                     doc->audit.counts[ELFO_AUDIT_SEV_LOW],
                     doc->audit.counts[ELFO_AUDIT_SEV_INFO],
                     flt_sev);
            fb_write_padded(w, r + 1 + row, c + 1, inner_w, plain_hdr);
            (void)vbuf;
            if (inner_w >= 14) {
                fb_move(w, r + 1 + row, c + 1 + 9);
                fb_printf(w, "%s%-4s\x1b[0m", verdict_col,
                          elfo_audit_verdict_str(doc->audit.verdict));
            }
            row++;
        }
        if (row < inner_h) {
            snprintf(line, sizeof(line),
                     "Mitigations: PIE=%s NX-Stack=%s RELRO=%s TEXTREL=%s",
                     doc->audit.is_pie_or_dyn ? "yes" : "no",
                     (doc->audit.has_gnu_stack && !doc->audit.gnu_stack_exec) ? "yes" : "NO",
                     relro_str,
                     doc->audit.has_textrel ? "YES" : "no");
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
        }

        size_t matching = 0u;
        const ElfoAuditFinding *selected_item = NULL;
        for (size_t i = 0u; i < doc->audit.count; i++) {
            if ((int)doc->audit.items[i].severity >= st->audit_min_sev) {
                if (matching == st->selected_audit) {
                    selected_item = &doc->audit.items[i];
                }
                matching++;
            }
        }
        if (matching > 0u && !selected_item) {
            /* Clamp display selection if filter reduced count */
            size_t m = 0u;
            for (size_t i = 0u; i < doc->audit.count; i++) {
                if ((int)doc->audit.items[i].severity >= st->audit_min_sev) {
                    if (m + 1u == matching) {
                        selected_item = &doc->audit.items[i];
                        break;
                    }
                    m++;
                }
            }
        }

        if (matching == 0u) {
            if (row < inner_h) {
                fb_append(w, "\x1b[32m");
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                                "No security audit findings at current severity filter.");
                fb_append(w, "\x1b[0m");
            }
        } else {
            if (row < inner_h) {
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                                "SEV   RULE_ID               OBJECT   SUMMARY");
            }
            int reserve_footer = (selected_item != NULL && inner_h - row >= 4) ? 2 : 0;
            int list_limit = inner_h - reserve_footer;
            size_t skip = st->scroll_y[ELFO_VIEW_SECURITY];
            size_t match_idx = 0u;
            for (size_t i = 0u; i < doc->audit.count && row < list_limit; i++) {
                const ElfoAuditFinding *f = &doc->audit.items[i];
                if ((int)f->severity < st->audit_min_sev) {
                    continue;
                }
                if (match_idx >= skip) {
                    char obj_s[20];
                    if (f->object_index >= 0) {
                        snprintf(obj_s, sizeof(obj_s), "%.3s#%d",
                                 elfo_audit_object_kind_str(f->object_kind), f->object_index);
                    } else {
                        snprintf(obj_s, sizeof(obj_s), "%.8s",
                                 elfo_audit_object_kind_str(f->object_kind));
                    }
                    const char *sev_tag = (f->severity == ELFO_AUDIT_SEV_CRIT) ? "CRIT" :
                                          (f->severity == ELFO_AUDIT_SEV_HIGH) ? "HIGH" :
                                          (f->severity == ELFO_AUDIT_SEV_MED)  ? "MED " :
                                          (f->severity == ELFO_AUDIT_SEV_LOW)  ? "LOW " : "INFO";
                    char row_txt[256];
                    snprintf(row_txt, sizeof(row_txt), "%-4s  %-20.20s  %-8.8s %.120s",
                             sev_tag, f->rule_id, obj_s,
                             f->title[0] ? f->title : f->message);
                    if (match_idx == st->selected_audit) {
                        fb_append(w, "\x1b[7m");
                        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, row_txt);
                        fb_append(w, "\x1b[0m");
                    } else {
                        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, row_txt);
                    }
                }
                match_idx++;
            }
            if (reserve_footer > 0 && selected_item != NULL) {
                while (row < inner_h - 2) {
                    fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
                }
                char dline[256];
                snprintf(dline, sizeof(dline), "Detail: %.158s", selected_item->message);
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, dline);
                snprintf(dline, sizeof(dline), "Fix   : %.158s", selected_item->remediation);
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, dline);
            }
        }
    } else {
        /* Hex view backed directly by doc->buf */
        if (doc->buf.size == 0u) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "Empty buffer.");
        } else {
            uint64_t off = st->hex_offset;
            if (off >= (uint64_t)doc->buf.size) {
                off = ((uint64_t)doc->buf.size - 1ULL) & ~15ULL;
            }
            for (; off < (uint64_t)doc->buf.size && row < inner_h; off += 16ULL) {
                char hex_part[50];
                char asc_part[17];
                size_t hp = 0u;
                for (size_t b = 0u; b < 16u; b++) {
                    if (off + b < (uint64_t)doc->buf.size) {
                        uint8_t byte_val = doc->buf.data[off + b];
                        snprintf(hex_part + hp, sizeof(hex_part) - hp, "%02x ", byte_val);
                        asc_part[b] = (byte_val >= 32u && byte_val <= 126u) ? (char)byte_val : '.';
                    } else {
                        snprintf(hex_part + hp, sizeof(hex_part) - hp, "   ");
                        asc_part[b] = ' ';
                    }
                    hp += 3u;
                }
                asc_part[16] = '\0';
                snprintf(line, sizeof(line), "%08llx: %s |%s|",
                         (unsigned long long)off, hex_part, asc_part);
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
            }
        }
    }

    while (row < inner_h) {
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
    }
}

static void render_bottom_findings(FbWriter *w,
                                   const ElfoTuiDocument *doc,
                                   const ElfoTuiState *st,
                                   int r,
                                   int c,
                                   int h,
                                   int width) {
    char title[64];
    snprintf(title, sizeof(title), "[ Log / Findings & Hints ]");
    draw_box(w, r, c, h, width, title, st->focused_pane == ELFO_PANE_BOTTOM);

    int inner_w = width - 2;
    int inner_h = h - 2;
    int row = 0;

    if (st->show_help) {
        static const char *const help_lines[4] = {
            "Keys: 1=Hdr 2=Seg 3=Sec 4=Sym/Rel 5=Audit 6=Hex | s=SymFilter f=AuditSev | Tab=Pane | j/k=Scroll",
            "Resize panes: [/] or -/+ (left/right), </> (top/bottom) | Enter(Seg/Sec)->Hex @ offset",
            "Actions: o=Open ELF path | ?=Toggle Help | q/Ctrl-C=Quit (restores terminal cleanly)",
            "Notice: ELFoscope never executes binaries; all views reflect core elfo_inspect_complete()."
        };
        for (int i = 0; i < 4 && row < inner_h; i++) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w, help_lines[i]);
        }
    } else if (doc && doc->loaded) {
        if (doc->findings.count == 0u) {
            fb_write_padded(w, r + 1 + row++, c + 1, inner_w,
                            "Validation clean: 0 errors, 0 security alerts, 0 warnings.");
        } else {
            for (size_t i = 0u; i < doc->findings.count && row < inner_h; i++) {
                const ElfoFinding *f = &doc->findings.items[i];
                char line[256];
                snprintf(line, sizeof(line), "[%s] %s: %s",
                         elfo_severity_str(f->severity), f->code, f->message);
                fb_write_padded(w, r + 1 + row++, c + 1, inner_w, line);
            }
        }
    }

    while (row < inner_h) {
        fb_write_padded(w, r + 1 + row++, c + 1, inner_w, "");
    }
}

int elfo_tui_render_frame(const ElfoTuiDocument *doc,
                          const ElfoTuiState *st,
                          char *out_buf,
                          size_t out_cap,
                          size_t *out_len) {
    if (!st || !out_buf || out_cap < 256u) {
        return -1;
    }

    FbWriter w;
    w.buf = out_buf;
    w.cap = out_cap;
    w.len = 0u;
    w.buf[0] = '\0';

    fb_append(&w, "\x1b[H");

    ElfoTuiLayout lay;
    elfo_tui_compute_layout(st, &lay);

    if (lay.too_small) {
        fb_append(&w, "\x1b[2J\x1b[H\x1b[1;33m");
        fb_printf(&w, "ELFoscope TUI: terminal too small (%dx%d).\r\n",
                  st->term_cols, st->term_rows);
        fb_printf(&w, "Minimum required: %dx%d. Resize terminal or press 'q' to quit.\x1b[0m",
                  ELFO_TUI_MIN_COLS, ELFO_TUI_MIN_ROWS);
        if (out_len) {
            *out_len = w.len;
        }
        return 0;
    }

    /* Row 1: Top bar */
    char topbar[512];
    snprintf(topbar, sizeof(topbar),
             " ELFoscope %s | %.200s | View:%d/6 | Split:%d%%/%d%% ",
             ELFOSCOPE_VERSION_STRING,
             (doc && doc->path[0] != '\0') ? doc->path : "<none>",
             (int)st->active_view + 1,
             st->left_pct,
             st->top_pct);
    fb_append(&w, "\x1b[1;44;37m");
    fb_write_padded(&w, 1, 1, st->term_cols, topbar);
    fb_append(&w, "\x1b[0m");

    /* Upper split */
    render_left_overview(&w, doc, st, 2, 1, lay.top_h, lay.left_w);
    render_right_detail(&w, doc, st, 2, 1 + lay.left_w, lay.top_h, lay.right_w);

    /* Bottom panel */
    render_bottom_findings(&w, doc, st, 2 + lay.top_h, 1, lay.bottom_h, st->term_cols);

    /* Bottom row: command prompt or status bar */
    char botbar[512];
    if (st->prompt_open) {
        snprintf(botbar, sizeof(botbar), " Open ELF path: %.259s_ (Enter=load, Esc=cancel)",
                 st->prompt_buf);
        fb_append(&w, "\x1b[1;43;30m");
    } else {
        snprintf(botbar, sizeof(botbar),
                 " 1:Hdr 2:Seg 3:Sec 4:Sym 5:Audit 6:Hex | s/f:Filter | Tab:Pane | -/+:Width | o:Open | q:Quit | %.130s",
                 st->status_msg);
        fb_append(&w, "\x1b[40;37m");
    }
    fb_write_padded(&w, st->term_rows, 1, st->term_cols, botbar);
    fb_append(&w, "\x1b[0m");

    if (out_len) {
        *out_len = w.len;
    }
    return 0;
}
