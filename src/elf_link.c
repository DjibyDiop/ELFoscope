#include "elfoscope.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#define ELFO_LINK_OBJ_MAX_PHDRS   32u
#define ELFO_LINK_OBJ_MAX_SHDRS   256u
#define ELFO_LINK_OBJ_MAX_SYMS    768u
#define ELFO_LINK_OBJ_MAX_RELOCS  768u
#define ELFO_LINK_OBJ_MAX_FINDS   64u
#define ELFO_LINK_MAX_FACTS       1024u

#define AR_MAGIC                  "!<arch>\n"
#define AR_THIN_MAGIC             "!<thin>\n"
#define AR_MAGIC_LEN              8u
#define AR_HDR_SIZE               60u

typedef enum {
    FACT_UNDEF_GLOBAL = 0,
    FACT_UNDEF_WEAK   = 1,
    FACT_DEF_STRONG   = 2,
    FACT_DEF_WEAK     = 3,
    FACT_DEF_COMMON   = 4
} FactKind;

typedef struct {
    uint16_t obj_idx;
    uint16_t symtab_shndx;
    uint16_t sym_idx;
    uint8_t  kind;
    uint8_t  bind;
    uint8_t  type;
    uint8_t  vis;
    uint16_t shndx;
    uint16_t reloc_refs;
    uint32_t global_sym_id;
    uint64_t size;
    uint64_t align;
    uint64_t first_reloc_off;
    uint32_t first_reloc_type;
    bool     has_reloc_ctx;
    char     first_reloc_sec[32];
} ObjSymFact;

typedef struct {
    ElfoLinkRelocStats reloc_stats;
} ObjRelocSummary;

static void copy_str(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0u;
    while (i + 1u < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static const char *base_name_ptr(const char *path) {
    if (!path) {
        return "<input>";
    }
    const char *last = path;
    for (const char *p = path; *p != '\0'; p++) {
        if (*p == '/' || *p == '\\') {
            last = p + 1;
        }
    }
    return (*last != '\0') ? last : path;
}

static void diag_push(ElfoLinkReport *rep,
                      ElfoLinkSeverity sev,
                      ElfoStatus status,
                      const char *code,
                      const char *symbol,
                      const char *consumer,
                      const char *provider,
                      const char *reloc_ctx,
                      const char *message,
                      const char *hint) {
    if (!rep) {
        return;
    }
    if (sev == ELFO_LINK_SEV_INFO) {
        rep->info_count++;
    } else if (sev == ELFO_LINK_SEV_WARN) {
        rep->warn_count++;
    } else if (sev == ELFO_LINK_SEV_ERROR) {
        rep->error_count++;
    }

    if (!rep->items || rep->count >= rep->capacity) {
        rep->dropped++;
        return;
    }

    ElfoLinkDiagnostic *d = &rep->items[rep->count++];
    memset(d, 0, sizeof(*d));
    d->severity = sev;
    d->status = status;
    copy_str(d->code, sizeof(d->code), code ? code : "ELFO-LNK-UNKNOWN");
    copy_str(d->symbol, sizeof(d->symbol), symbol);
    copy_str(d->consumer, sizeof(d->consumer), consumer);
    copy_str(d->provider, sizeof(d->provider), provider);
    copy_str(d->reloc_ctx, sizeof(d->reloc_ctx), reloc_ctx);
    copy_str(d->message, sizeof(d->message), message);
    copy_str(d->hint, sizeof(d->hint), hint);
}

void elfo_link_config_init(ElfoLinkConfig *cfg) {
    if (!cfg) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    copy_str(cfg->entry_symbol, sizeof(cfg->entry_symbol), "_start");
    cfg->check_entry = true;
    cfg->strict = false;
}

static void sanitize_member_name(char *s) {
    if (!s) {
        return;
    }
    for (size_t i = 0u; s[i] != '\0'; i++) {
        uint8_t c = (uint8_t)s[i];
        if (c < 0x20u || c >= 0x7fu) {
            s[i] = '.';
        }
    }
}

static bool is_pow2_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

static bool parse_dec_u64_field(const uint8_t *field, size_t len, uint64_t *out) {
    if (!field || !out || len == 0u) {
        return false;
    }
    size_t i = 0u;
    while (i < len && field[i] == ' ') {
        i++;
    }
    size_t end = len;
    while (end > i && (field[end - 1u] == ' ' || field[end - 1u] == '\0')) {
        end--;
    }
    if (i >= end) {
        return false;
    }
    uint64_t val = 0ULL;
    for (size_t k = i; k < end; k++) {
        uint8_t c = field[k];
        if (c < (uint8_t)'0' || c > (uint8_t)'9') {
            return false;
        }
        uint64_t digit = (uint64_t)(c - (uint8_t)'0');
        if (val > (UINT64_MAX - digit) / 10ULL) {
            return false;
        }
        val = val * 10ULL + digit;
    }
    *out = val;
    return true;
}

static int32_t find_or_add_global_sym(ElfoLinkGraph *graph, const char *name) {
    if (!graph || !name || name[0] == '\0') {
        return -1;
    }
    for (size_t i = 0u; i < graph->symbol_count; i++) {
        if (strcmp(graph->symbols[i].name, name) == 0) {
            return (int32_t)i;
        }
    }
    if (graph->symbol_count >= ELFO_LINK_MAX_SYMBOLS) {
        graph->truncated = true;
        return -1;
    }
    uint32_t id = (uint32_t)graph->symbol_count++;
    ElfoLinkSymbol *s = &graph->symbols[id];
    memset(s, 0, sizeof(*s));
    copy_str(s->name, sizeof(s->name), name);
    s->provider_obj = -1;
    for (size_t k = 0u; k < 4u; k++) {
        s->def_objs[k] = -1;
        s->ref_objs[k] = -1;
    }
    return (int32_t)id;
}

static const ElfoSym *lookup_sym_in_section(const ElfoSym *syms,
                                            size_t sym_count,
                                            uint32_t symtab_shndx,
                                            uint32_t sym_idx) {
    for (size_t i = 0u; i < sym_count; i++) {
        if (syms[i].section_index == symtab_shndx && syms[i].index == sym_idx) {
            return &syms[i];
        }
    }
    return NULL;
}

static uint32_t reloc_width_bytes(uint32_t r_type) {
    switch (r_type) {
    case ELFO_R_X86_64_NONE:
        return 0u;
    case ELFO_R_X86_64_8:
    case ELFO_R_X86_64_PC8:
        return 1u;
    case ELFO_R_X86_64_16:
    case ELFO_R_X86_64_PC16:
        return 2u;
    case ELFO_R_X86_64_PC32:
    case ELFO_R_X86_64_GOT32:
    case ELFO_R_X86_64_PLT32:
    case ELFO_R_X86_64_GOTPCREL:
    case ELFO_R_X86_64_32:
    case ELFO_R_X86_64_32S:
    case ELFO_R_X86_64_TLSGD:
    case ELFO_R_X86_64_TLSLD:
    case ELFO_R_X86_64_DTPOFF32:
    case ELFO_R_X86_64_GOTTPOFF:
    case ELFO_R_X86_64_TPOFF32:
    case ELFO_R_X86_64_GOTPC32:
    case ELFO_R_X86_64_SIZE32:
    case ELFO_R_X86_64_GOTPCRELX:
    case ELFO_R_X86_64_REX_GOTPCRELX:
        return 4u;
    case ELFO_R_X86_64_64:
    case ELFO_R_X86_64_COPY:
    case ELFO_R_X86_64_GLOB_DAT:
    case ELFO_R_X86_64_JUMP_SLOT:
    case ELFO_R_X86_64_RELATIVE:
    case ELFO_R_X86_64_DTPMOD64:
    case ELFO_R_X86_64_DTPOFF64:
    case ELFO_R_X86_64_TPOFF64:
    case ELFO_R_X86_64_PC64:
    case ELFO_R_X86_64_GOTOFF64:
    case ELFO_R_X86_64_SIZE64:
    case ELFO_R_X86_64_IRELATIVE:
        return 8u;
    default:
        return 0u;
    }
}

static bool is_32bit_reloc(uint32_t r_type) {
    return reloc_width_bytes(r_type) == 4u;
}

static bool is_abs_alloc_reloc(uint32_t r_type) {
    return r_type == ELFO_R_X86_64_64 ||
           r_type == ELFO_R_X86_64_32 ||
           r_type == ELFO_R_X86_64_32S ||
           r_type == ELFO_R_X86_64_16 ||
           r_type == ELFO_R_X86_64_8;
}

static void record_reloc_note(ElfoLinkGraph *graph,
                              uint32_t obj_idx,
                              const ElfoReloc *r,
                              const char *kind,
                              const char *detail) {
    if (!graph || graph->reloc_note_count >= ELFO_LINK_MAX_RELOC_NOTES) {
        if (graph) {
            graph->truncated = true;
        }
        return;
    }
    ElfoLinkRelocNote *n = &graph->reloc_notes[graph->reloc_note_count++];
    memset(n, 0, sizeof(*n));
    n->obj_index = obj_idx;
    n->reloc_index = r->index;
    n->r_type = r->r_type;
    n->r_offset = r->r_offset;
    n->r_addend = r->r_addend;
    copy_str(n->section_name, sizeof(n->section_name), r->section_name);
    copy_str(n->target_name, sizeof(n->target_name), r->target_name);
    copy_str(n->sym_name, sizeof(n->sym_name), r->sym_name);
    copy_str(n->kind, sizeof(n->kind), kind);
    copy_str(n->detail, sizeof(n->detail), detail);
}

static ElfoStatus analyze_object_slice(const ElfoBuffer *obj_buf,
                                       uint32_t input_idx,
                                       const char *input_path,
                                       const char *member_name,
                                       bool from_archive,
                                       uint64_t member_offset,
                                       ElfoLinkGraph *graph,
                                       ElfoLinkReport *report,
                                       ObjSymFact *facts,
                                       size_t *io_fact_count,
                                       ObjRelocSummary *obj_rel_sum,
                                       bool *out_cap_warned) {
    if (graph->object_count >= ELFO_LINK_MAX_OBJECTS) {
        graph->truncated = true;
        if (!*out_cap_warned) {
            *out_cap_warned = true;
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_CAPACITY,
                      "ELFO-LNK-CAPACITY", "", base_name_ptr(input_path), "", "",
                      "Maximum link object capacity exceeded",
                      "Reduce input count or raise ELFO_LINK_MAX_OBJECTS.");
        }
        return ELFO_ERR_CAPACITY;
    }

    uint32_t obj_idx = (uint32_t)graph->object_count++;
    ElfoLinkObject *obj = &graph->objects[obj_idx];
    memset(obj, 0, sizeof(*obj));
    obj->obj_index = obj_idx;
    obj->input_index = input_idx;
    obj->from_archive = from_archive;
    obj->archive_needed = !from_archive;
    obj->single_pass_extracted = !from_archive;
    obj->member_offset = member_offset;
    obj->member_size = (uint64_t)obj_buf->size;
    const char *in_base = base_name_ptr(input_path);
    copy_str(obj->input_name, sizeof(obj->input_name), in_base);
    if (from_archive) {
        const char *mem_src = (member_name && member_name[0]) ? member_name : "<member>";
        copy_str(obj->member_name, sizeof(obj->member_name), mem_src);
        snprintf(obj->display_name, sizeof(obj->display_name), "%.56s(%.56s)",
                 in_base, mem_src);
    } else {
        copy_str(obj->display_name, sizeof(obj->display_name), in_base);
    }

    ElfoHeader hdr;
    ElfoPhdr phdrs[ELFO_LINK_OBJ_MAX_PHDRS];
    ElfoShdr shdrs[ELFO_LINK_OBJ_MAX_SHDRS];
    ElfoSym syms[ELFO_LINK_OBJ_MAX_SYMS];
    ElfoReloc relocs[ELFO_LINK_OBJ_MAX_RELOCS];
    ElfoFinding pfindings_buf[ELFO_LINK_OBJ_MAX_FINDS];
    ElfoFindingList pfindings;
    elfo_findings_init(&pfindings, pfindings_buf, ELFO_LINK_OBJ_MAX_FINDS);

    ElfoProgramSummary psum;
    ElfoSectionSummary ssum;
    ElfoSymbolSummary ysum;
    size_t ph_n = 0u, sh_n = 0u, sym_n = 0u, rel_n = 0u;

    ElfoStatus st = elfo_inspect_complete(obj_buf, &hdr,
                                          phdrs, ELFO_LINK_OBJ_MAX_PHDRS, &ph_n, &psum,
                                          shdrs, ELFO_LINK_OBJ_MAX_SHDRS, &sh_n, &ssum,
                                          syms, ELFO_LINK_OBJ_MAX_SYMS, &sym_n,
                                          relocs, ELFO_LINK_OBJ_MAX_RELOCS, &rel_n,
                                          &ysum, &pfindings);

    if (obj_buf->size < ELFO_EHDR64_SIZE ||
        hdr.ei_magic[0] != 0x7Fu || hdr.ei_magic[1] != (uint8_t)'E' ||
        hdr.ei_magic[2] != (uint8_t)'L' || hdr.ei_magic[3] != (uint8_t)'F') {
        char msg[192];
        snprintf(msg, sizeof(msg), "Input %.96s is not a valid ELF64 object (%s)",
                 obj->display_name, elfo_status_str(st));
        diag_push(report, ELFO_LINK_SEV_ERROR, (st != ELFO_OK) ? st : ELFO_ERR_BAD_MAGIC,
                  "ELFO-LNK-BAD-INPUT", "", obj->display_name, "", "",
                  msg, "Provide valid ELF64 x86-64 relocatable (.o) objects or ar (.a) archives.");
        return (st != ELFO_OK) ? st : ELFO_ERR_BAD_MAGIC;
    }

    if (st != ELFO_OK || pfindings.error_count > 0u) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Malformed ELF64 object %.96s: %s (%zu parse error(s))",
                 obj->display_name,
                 (pfindings.count > 0u) ? pfindings.items[0].code : elfo_status_str(st),
                 pfindings.error_count);
        diag_push(report, ELFO_LINK_SEV_ERROR, (st != ELFO_OK) ? st : ELFO_ERR_BAD_HEADER,
                  "ELFO-LNK-BAD-OBJECT", "", obj->display_name, "", "",
                  msg, "Rebuild object file; inspect with 'elfoscope validate' for details.");
        return (st != ELFO_OK) ? st : ELFO_ERR_BAD_HEADER;
    }

    if (hdr.e_type != ELFO_ET_REL) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Object %.96s has e_type=%s; expected ET_REL relocatable object",
                 obj->display_name, elfo_type_str(hdr.e_type));
        diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_HEADER,
                  "ELFO-LNK-NOT-REL", "", obj->display_name, "", "",
                  msg, "Pass unlinked .o relocatable objects or .a static archives to 'link'.");
        return ELFO_ERR_BAD_HEADER;
    }

    obj->valid_elf = true;

    for (size_t s = 0u; s < sh_n; s++) {
        if (strcmp(shdrs[s].name, ".note.GNU-stack") == 0) {
            obj->has_note_gnu_stack = true;
            if ((shdrs[s].sh_flags & ELFO_SHF_EXECINSTR) != 0ULL) {
                obj->exec_gnu_stack = true;
            }
        }
    }

    size_t fact_start = *io_fact_count;

    for (size_t i = 0u; i < sym_n; i++) {
        const ElfoSym *sym = &syms[i];
        if (sym->is_dynamic || sym->index == 0u ||
            sym->bind == ELFO_STB_LOCAL || sym->name[0] == '\0') {
            continue;
        }

        int32_t gsym_id = find_or_add_global_sym(graph, sym->name);
        if (gsym_id < 0) {
            if (!*out_cap_warned) {
                *out_cap_warned = true;
                diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_CAPACITY,
                          "ELFO-LNK-CAPACITY", sym->name, obj->display_name, "", "",
                          "Global link symbol capacity exceeded",
                          "Reduce symbol count or raise ELFO_LINK_MAX_SYMBOLS.");
            }
            continue;
        }

        if (*io_fact_count >= ELFO_LINK_MAX_FACTS) {
            graph->truncated = true;
            if (!*out_cap_warned) {
                *out_cap_warned = true;
                diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_CAPACITY,
                          "ELFO-LNK-CAPACITY", sym->name, obj->display_name, "", "",
                          "Per-object symbol fact capacity exceeded",
                          "Reduce input complexity or raise ELFO_LINK_MAX_FACTS.");
            }
            continue;
        }

        ObjSymFact *f = &facts[(*io_fact_count)++];
        memset(f, 0, sizeof(*f));
        f->obj_idx = (uint16_t)obj_idx;
        f->symtab_shndx = (uint16_t)sym->section_index;
        f->sym_idx = (uint16_t)sym->index;
        f->bind = sym->bind;
        f->type = sym->type;
        f->vis = sym->visibility;
        f->shndx = sym->st_shndx;
        f->global_sym_id = (uint32_t)gsym_id;
        f->size = sym->st_size;
        f->align = sym->st_value;

        if (sym->is_undef) {
            f->kind = sym->is_weak ? FACT_UNDEF_WEAK : FACT_UNDEF_GLOBAL;
            obj->undef_count++;
        } else if (sym->is_common) {
            f->kind = FACT_DEF_COMMON;
            obj->common_count++;
            if (!is_pow2_u64(sym->st_value)) {
                char msg[192];
                snprintf(msg, sizeof(msg),
                         "Invalid SHN_COMMON alignment (%llu) for '%s' in %s (expected non-zero power of 2)",
                         (unsigned long long)sym->st_value, sym->name, obj->display_name);
                diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                          "ELFO-LNK-COMMON-ALIGN", sym->name, obj->display_name, "", "",
                          msg, "Check compiler output; System V ABI requires power-of-2 common alignment.");
            }
        } else if (sym->is_weak) {
            f->kind = FACT_DEF_WEAK;
            obj->defined_count++;
        } else {
            f->kind = FACT_DEF_STRONG;
            obj->defined_count++;
        }
    }

    size_t fact_end = *io_fact_count;

    /* Relocation intelligence per object */
    ElfoLinkRelocStats *rs = &obj_rel_sum[obj_idx].reloc_stats;
    obj->reloc_count = (uint32_t)rel_n;

    for (size_t ri = 0u; ri < rel_n; ri++) {
        const ElfoReloc *r = &relocs[ri];
        ElfoRelocClass rclass = elfo_x86_64_reloc_class(r->r_type);
        rs->total_relocs++;
        if (rclass == ELFO_RCLASS_PCREL) {
            rs->pc_rel_count++;
        } else if (rclass == ELFO_RCLASS_ABS) {
            rs->abs_count++;
        } else if (rclass == ELFO_RCLASS_GOTTLS) {
            rs->got_tls_count++;
        } else if (rclass != ELFO_RCLASS_NONE) {
            rs->other_count++;
        }

        const ElfoSym *rsym = lookup_sym_in_section(syms, sym_n, r->symtab_shndx, r->sym_idx);
        if (rsym && rsym->is_undef && !rsym->is_dynamic) {
            rs->undef_reloc_count++;
            if (rsym->bind != ELFO_STB_LOCAL && rsym->name[0] != '\0') {
                for (size_t fi = fact_start; fi < fact_end; fi++) {
                    if (facts[fi].symtab_shndx == (uint16_t)rsym->section_index &&
                        facts[fi].sym_idx == (uint16_t)rsym->index) {
                        facts[fi].reloc_refs++;
                        if (!facts[fi].has_reloc_ctx) {
                            facts[fi].has_reloc_ctx = true;
                            facts[fi].first_reloc_off = r->r_offset;
                            facts[fi].first_reloc_type = r->r_type;
                            copy_str(facts[fi].first_reloc_sec,
                                     sizeof(facts[fi].first_reloc_sec),
                                     r->target_name[0] ? r->target_name : r->section_name);
                        }
                        break;
                    }
                }
            }
        }

        const ElfoShdr *tsec = ((size_t)r->target_shndx < sh_n) ? &shdrs[r->target_shndx] : NULL;
        uint32_t width = reloc_width_bytes(r->r_type);

        if (r->r_type != ELFO_R_X86_64_NONE) {
            uint64_t rend = 0ULL;
            bool oob = (r->target_shndx == 0u || !tsec ||
                        tsec->sh_type == ELFO_SHT_NOBITS ||
                        !elfo_checked_add_u64(r->r_offset, (uint64_t)width, &rend) ||
                        rend > tsec->sh_size);
            if (oob) {
                rs->oob_reloc_count++;
                char detail[160];
                snprintf(detail, sizeof(detail),
                         "%s reloc #%u at 0x%llx (width=%u) out of target section bounds",
                         elfo_x86_64_reloc_str(r->r_type), r->index,
                         (unsigned long long)r->r_offset, width);
                record_reloc_note(graph, obj_idx, r, "OFFSET_OOB", detail);
                char ctx[96];
                snprintf(ctx, sizeof(ctx), "%.32s+0x%llx (%s)",
                         r->target_name[0] ? r->target_name : r->section_name,
                         (unsigned long long)r->r_offset,
                         elfo_x86_64_reloc_str(r->r_type));
                diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                          "ELFO-LNK-RELOC-OOB", r->sym_name, obj->display_name, "", ctx,
                          detail, "Ensure relocation offset+width fits inside non-NOBITS target section.");
            }
        }

        if (tsec && (tsec->sh_flags & ELFO_SHF_ALLOC) != 0ULL) {
            bool ro_or_exec = ((tsec->sh_flags & ELFO_SHF_WRITE) == 0ULL);

            if (r->r_type == ELFO_R_X86_64_32 || r->r_type == ELFO_R_X86_64_32S) {
                rs->non_pic_reloc_count++;
                char detail[160];
                snprintf(detail, sizeof(detail),
                         "%s against %.40s in %.24s requires non-PIE/small code model",
                         elfo_x86_64_reloc_str(r->r_type),
                         r->sym_name[0] ? r->sym_name : "<sym>",
                         tsec->name[0] ? tsec->name : "<sec>");
                record_reloc_note(graph, obj_idx, r, "NON_PIC_ABS32", detail);
            }

            if (is_abs_alloc_reloc(r->r_type) && ro_or_exec) {
                rs->textrel_risk_count++;
                char detail[160];
                snprintf(detail, sizeof(detail),
                         "Absolute %s in read-only/exec section %.24s creates TEXTREL or fails -pie/-shared",
                         elfo_x86_64_reloc_str(r->r_type),
                         tsec->name[0] ? tsec->name : "<sec>");
                record_reloc_note(graph, obj_idx, r, "TEXTREL_RISK", detail);
            }

            if (r->r_type == ELFO_R_X86_64_PC32 && rsym && rsym->is_undef && !rsym->is_local) {
                rs->non_pic_reloc_count++;
                char detail[160];
                snprintf(detail, sizeof(detail),
                         "R_X86_64_PC32 against external symbol %.40s in %.24s (not DSO-PIC safe)",
                         rsym->name, tsec->name[0] ? tsec->name : "<sec>");
                record_reloc_note(graph, obj_idx, r, "PC32_EXTERNAL", detail);
            }

            if (is_32bit_reloc(r->r_type)) {
                bool add_risk = (r->r_addend < (int64_t)INT32_MIN || r->r_addend > (int64_t)INT32_MAX) ||
                                (r->r_type == ELFO_R_X86_64_32 && r->r_addend < 0);
                if (add_risk) {
                    rs->signed32_risk_count++;
                    char detail[160];
                    snprintf(detail, sizeof(detail),
                             "%s addend %lld risks 32-bit overflow/truncation",
                             elfo_x86_64_reloc_str(r->r_type), (long long)r->r_addend);
                    record_reloc_note(graph, obj_idx, r, "SIGNED32_ADDEND", detail);
                }
            }

            if ((tsec->sh_flags & ELFO_SHF_EXECINSTR) == 0ULL &&
                strcmp(tsec->name, ".eh_frame") != 0 &&
                width >= 2u &&
                (r->r_offset % (uint64_t)width) != 0ULL) {
                rs->unaligned_reloc_count++;
                char detail[160];
                snprintf(detail, sizeof(detail),
                         "%u-byte %s at unaligned offset 0x%llx in %.24s",
                         width, elfo_x86_64_reloc_str(r->r_type),
                         (unsigned long long)r->r_offset,
                         tsec->name[0] ? tsec->name : "<data>");
                record_reloc_note(graph, obj_idx, r, "UNALIGNED", detail);
            }
        }
    }

    return ELFO_OK;
}

static bool is_all_spaces(const uint8_t *p, size_t n) {
    for (size_t i = 0u; i < n; i++) {
        if (p[i] != (uint8_t)' ') {
            return false;
        }
    }
    return true;
}

static ElfoStatus parse_ar_archive(const ElfoBuffer *buf,
                                   uint32_t input_idx,
                                   const char *input_path,
                                   ElfoLinkGraph *graph,
                                   ElfoLinkReport *report,
                                   ObjSymFact *facts,
                                   size_t *io_fact_count,
                                   ObjRelocSummary *obj_rel_sum,
                                   bool *out_cap_warned) {
    ElfoLinkInputInfo *inp = &graph->inputs[input_idx];
    inp->kind = ELFO_LINK_INPUT_ARCHIVE;

    const uint8_t *longnames = NULL;
    uint64_t longnames_sz = 0ULL;
    uint64_t off = AR_MAGIC_LEN;
    uint32_t elf_members = 0u;
    ElfoStatus first_err = ELFO_OK;

    while (off < (uint64_t)buf->size) {
        if (!elfo_range_in_bounds(buf->size, off, AR_HDR_SIZE)) {
            char msg[192];
            snprintf(msg, sizeof(msg), "Truncated ar member header at offset 0x%llx in %.80s",
                     (unsigned long long)off, base_name_ptr(input_path));
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_TRUNCATED,
                      "ELFO-LNK-ARCHIVE-TRUNCATED", "", base_name_ptr(input_path), "", "",
                      msg, "Rebuild static archive cleanly with 'ar rcs'.");
            return ELFO_ERR_TRUNCATED;
        }

        const uint8_t *hdr = buf->data + (size_t)off;
        if (hdr[58] != 0x60u || hdr[59] != (uint8_t)'\n') {
            char msg[192];
            snprintf(msg, sizeof(msg), "Invalid ar member magic at offset 0x%llx in %.80s",
                     (unsigned long long)off, base_name_ptr(input_path));
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_ARCHIVE,
                      "ELFO-LNK-ARCHIVE-BAD", "", base_name_ptr(input_path), "", "",
                      msg, "Input archive is corrupted; recreate with 'ar rcs'.");
            return ELFO_ERR_BAD_ARCHIVE;
        }

        uint64_t msize = 0ULL;
        if (!parse_dec_u64_field(hdr + 48u, 10u, &msize)) {
            char msg[192];
            snprintf(msg, sizeof(msg), "Malformed ar member size at offset 0x%llx in %.80s",
                     (unsigned long long)off, base_name_ptr(input_path));
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_ARCHIVE,
                      "ELFO-LNK-ARCHIVE-BAD", "", base_name_ptr(input_path), "", "",
                      msg, "Archive member header has invalid ASCII decimal size.");
            return ELFO_ERR_BAD_ARCHIVE;
        }

        uint64_t payload_off = off + AR_HDR_SIZE;
        uint64_t payload_end = 0ULL;
        if (!elfo_checked_add_u64(payload_off, msize, &payload_end) ||
            payload_end > (uint64_t)buf->size) {
            char msg[192];
            snprintf(msg, sizeof(msg), "Truncated ar member payload at offset 0x%llx in %.80s",
                     (unsigned long long)payload_off, base_name_ptr(input_path));
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_TRUNCATED,
                      "ELFO-LNK-ARCHIVE-TRUNCATED", "", base_name_ptr(input_path), "", "",
                      msg, "Static archive is truncated before member end.");
            return ELFO_ERR_TRUNCATED;
        }

        char raw_name[17];
        memcpy(raw_name, hdr, 16u);
        raw_name[16] = '\0';
        size_t rlen = 16u;
        while (rlen > 0u && raw_name[rlen - 1u] == ' ') {
            raw_name[--rlen] = '\0';
        }

        bool skip_member = false;
        char member_name[96];
        member_name[0] = '\0';
        uint64_t elf_off = payload_off;
        uint64_t elf_sz = msize;

        if ((raw_name[0] == '/' && is_all_spaces(hdr + 1u, 15u)) ||
            strcmp(raw_name, "/SYM64/") == 0 ||
            strcmp(raw_name, "__.SYMDEF") == 0 ||
            strcmp(raw_name, "__.SYMDEF SORTED") == 0) {
            skip_member = true;
        } else if (strcmp(raw_name, "//") == 0) {
            longnames = buf->data + (size_t)payload_off;
            longnames_sz = msize;
            skip_member = true;
        } else if (raw_name[0] == '/' && raw_name[1] >= '0' && raw_name[1] <= '9') {
            uint64_t l_off = 0ULL;
            if (!parse_dec_u64_field((const uint8_t *)(raw_name + 1), rlen - 1u, &l_off) ||
                !longnames || l_off >= longnames_sz) {
                char msg[192];
                snprintf(msg, sizeof(msg), "Invalid SVR4 longname reference '%s' in %.80s",
                         raw_name, base_name_ptr(input_path));
                diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_ARCHIVE,
                          "ELFO-LNK-ARCHIVE-BAD", "", base_name_ptr(input_path), "", "",
                          msg, "Archive '//' longname string table is missing or out of bounds.");
                return ELFO_ERR_BAD_ARCHIVE;
            }
            size_t out_i = 0u;
            for (uint64_t k = l_off; k < longnames_sz && out_i + 1u < sizeof(member_name); k++) {
                uint8_t ch = longnames[k];
                if (ch == (uint8_t)'\n' || ch == (uint8_t)'\0') {
                    break;
                }
                if (ch == (uint8_t)'/') {
                    break;
                }
                member_name[out_i++] = (char)ch;
            }
            member_name[out_i] = '\0';
        } else if (strncmp(raw_name, "#1/", 3) == 0) {
            uint64_t nlen = 0ULL;
            if (!parse_dec_u64_field((const uint8_t *)(raw_name + 3), rlen - 3u, &nlen) ||
                nlen > msize) {
                diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_ARCHIVE,
                          "ELFO-LNK-ARCHIVE-BAD", "", base_name_ptr(input_path), "", "",
                          "Invalid BSD #1/ extended archive member name length",
                          "Recreate static archive with standard 'ar rcs'.");
                return ELFO_ERR_BAD_ARCHIVE;
            }
            size_t copy_n = (nlen < sizeof(member_name) - 1u) ? (size_t)nlen : (sizeof(member_name) - 1u);
            memcpy(member_name, buf->data + (size_t)payload_off, copy_n);
            member_name[copy_n] = '\0';
            while (copy_n > 0u && member_name[copy_n - 1u] == '\0') {
                copy_n--;
            }
            elf_off = payload_off + nlen;
            elf_sz = msize - nlen;
        } else {
            if (rlen > 0u && raw_name[rlen - 1u] == '/') {
                raw_name[rlen - 1u] = '\0';
            }
            copy_str(member_name, sizeof(member_name), raw_name);
        }

        if (!skip_member) {
            sanitize_member_name(member_name);
            elf_members++;
            inp->member_count++;
            ElfoBuffer mbuf;
            (void)elfo_buf_init(&mbuf, buf->data + (size_t)elf_off, (size_t)elf_sz);
            ElfoStatus mst = analyze_object_slice(&mbuf, input_idx, input_path, member_name,
                                                  true, elf_off, graph, report,
                                                  facts, io_fact_count, obj_rel_sum,
                                                  out_cap_warned);
            if (mst != ELFO_OK && first_err == ELFO_OK) {
                first_err = mst;
            }
        }

        off = payload_end;
        if ((off & 1ULL) != 0ULL && off < (uint64_t)buf->size) {
            off += 1ULL;
        }
    }

    if (elf_members == 0u) {
        char msg[192];
        snprintf(msg, sizeof(msg), "Static archive %.96s contains zero ELF object members",
                 base_name_ptr(input_path));
        diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                  "ELFO-LNK-ARCHIVE-EMPTY", "", base_name_ptr(input_path), "", "",
                  msg, "Add compiled .o objects to the archive or omit unused empty archive.");
    }

    inp->valid = (first_err == ELFO_OK);
    return first_err;
}

static bool obj_defines_sym(const ObjSymFact *facts,
                            size_t fact_count,
                            uint32_t obj_idx,
                            uint32_t gsym_id) {
    for (size_t i = 0u; i < fact_count; i++) {
        if (facts[i].obj_idx == (uint16_t)obj_idx &&
            facts[i].global_sym_id == gsym_id &&
            (facts[i].kind == FACT_DEF_STRONG ||
             facts[i].kind == FACT_DEF_WEAK ||
             facts[i].kind == FACT_DEF_COMMON)) {
            return true;
        }
    }
    return false;
}

static bool sym_defined_in_mask(const ObjSymFact *facts,
                                size_t fact_count,
                                const bool *active_mask,
                                uint32_t gsym_id) {
    for (size_t i = 0u; i < fact_count; i++) {
        if (facts[i].global_sym_id == gsym_id &&
            active_mask[facts[i].obj_idx] &&
            (facts[i].kind == FACT_DEF_STRONG ||
             facts[i].kind == FACT_DEF_WEAK ||
             facts[i].kind == FACT_DEF_COMMON)) {
            return true;
        }
    }
    return false;
}

static bool sym_undef_global_in_mask(const ObjSymFact *facts,
                                     size_t fact_count,
                                     const bool *active_mask,
                                     uint32_t gsym_id) {
    for (size_t i = 0u; i < fact_count; i++) {
        if (facts[i].global_sym_id == gsym_id &&
            active_mask[facts[i].obj_idx] &&
            facts[i].kind == FACT_UNDEF_GLOBAL) {
            return true;
        }
    }
    return false;
}

static void compute_archive_extraction(ElfoLinkGraph *graph,
                                       const ElfoLinkConfig *cfg,
                                       const ObjSymFact *facts,
                                       size_t fact_count) {
    bool closure_mask[ELFO_LINK_MAX_OBJECTS];
    bool single_mask[ELFO_LINK_MAX_OBJECTS];
    memset(closure_mask, 0, sizeof(closure_mask));
    memset(single_mask, 0, sizeof(single_mask));

    for (size_t o = 0u; o < graph->object_count; o++) {
        if (graph->objects[o].valid_elf && !graph->objects[o].from_archive) {
            closure_mask[o] = true;
        }
    }

    /* Pull archive member providing entry symbol if entry is checked and not yet in .o set */
    int32_t entry_gid = -1;
    if (cfg->check_entry && cfg->entry_symbol[0] != '\0') {
        for (size_t s = 0u; s < graph->symbol_count; s++) {
            if (strcmp(graph->symbols[s].name, cfg->entry_symbol) == 0) {
                entry_gid = (int32_t)s;
                break;
            }
        }
        if (entry_gid >= 0 &&
            !sym_defined_in_mask(facts, fact_count, closure_mask, (uint32_t)entry_gid)) {
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (graph->objects[o].valid_elf && graph->objects[o].from_archive &&
                    obj_defines_sym(facts, fact_count, (uint32_t)o, (uint32_t)entry_gid)) {
                    closure_mask[o] = true;
                    break;
                }
            }
        }
    }

    /* Full demand-driven closure regardless of archive position */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t s = 0u; s < graph->symbol_count; s++) {
            uint32_t gid = (uint32_t)s;
            if (!sym_undef_global_in_mask(facts, fact_count, closure_mask, gid)) {
                continue;
            }
            if (sym_defined_in_mask(facts, fact_count, closure_mask, gid)) {
                continue;
            }
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (!graph->objects[o].valid_elf || !graph->objects[o].from_archive ||
                    closure_mask[o]) {
                    continue;
                }
                if (obj_defines_sym(facts, fact_count, (uint32_t)o, gid)) {
                    closure_mask[o] = true;
                    changed = true;
                    break;
                }
            }
        }
    }

    /* Real Unix single-pass left-to-right ld archive simulation */
    for (size_t inp = 0u; inp < graph->input_count; inp++) {
        if (graph->inputs[inp].kind == ELFO_LINK_INPUT_OBJECT) {
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (graph->objects[o].input_index == (uint32_t)inp &&
                    graph->objects[o].valid_elf &&
                    !graph->objects[o].from_archive) {
                    single_mask[o] = true;
                }
            }
            continue;
        }
        if (graph->inputs[inp].kind != ELFO_LINK_INPUT_ARCHIVE) {
            continue;
        }
        bool inp_changed = true;
        while (inp_changed) {
            inp_changed = false;
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (graph->objects[o].input_index != (uint32_t)inp ||
                    !graph->objects[o].valid_elf ||
                    !graph->objects[o].from_archive ||
                    single_mask[o]) {
                    continue;
                }
                bool needed_now = false;
                for (size_t fi = 0u; fi < fact_count; fi++) {
                    if (facts[fi].obj_idx != (uint16_t)o) {
                        continue;
                    }
                    if (facts[fi].kind != FACT_DEF_STRONG &&
                        facts[fi].kind != FACT_DEF_WEAK &&
                        facts[fi].kind != FACT_DEF_COMMON) {
                        continue;
                    }
                    uint32_t gid = facts[fi].global_sym_id;
                    bool need_sym = sym_undef_global_in_mask(facts, fact_count, single_mask, gid) ||
                                    (entry_gid >= 0 && gid == (uint32_t)entry_gid);
                    if (need_sym &&
                        !sym_defined_in_mask(facts, fact_count, single_mask, gid)) {
                        needed_now = true;
                        break;
                    }
                }
                if (needed_now) {
                    single_mask[o] = true;
                    inp_changed = true;
                }
            }
        }
    }

    for (size_t o = 0u; o < graph->object_count; o++) {
        ElfoLinkObject *obj = &graph->objects[o];
        if (!obj->valid_elf) {
            continue;
        }
        obj->archive_needed = closure_mask[o];
        obj->single_pass_extracted = single_mask[o];
        if (obj->from_archive) {
            ElfoLinkInputInfo *inp = &graph->inputs[obj->input_index];
            if (obj->archive_needed) {
                inp->needed_member_count++;
            } else {
                inp->unused_member_count++;
            }
        }
    }
}

static void record_def_obj(ElfoLinkSymbol *sym, int32_t obj_idx) {
    for (size_t i = 0u; i < sym->def_obj_count; i++) {
        if (sym->def_objs[i] == obj_idx) {
            return;
        }
    }
    if (sym->def_obj_count < 4u) {
        sym->def_objs[sym->def_obj_count++] = obj_idx;
    }
}

static void record_ref_obj(ElfoLinkSymbol *sym, int32_t obj_idx) {
    for (size_t i = 0u; i < sym->ref_obj_count; i++) {
        if (sym->ref_objs[i] == obj_idx) {
            return;
        }
    }
    if (sym->ref_obj_count < 4u) {
        sym->ref_objs[sym->ref_obj_count++] = obj_idx;
    }
}

static void resolve_symbols_and_edges(ElfoLinkGraph *graph,
                                      ElfoLinkReport *report,
                                      const ObjSymFact *facts,
                                      size_t fact_count) {
    /* Pass 1: Aggregate symbol definitions & references across active objects */
    for (size_t fi = 0u; fi < fact_count; fi++) {
        const ObjSymFact *f = &facts[fi];
        const ElfoLinkObject *obj = &graph->objects[f->obj_idx];
        if (!obj->valid_elf || (obj->from_archive && !obj->archive_needed)) {
            continue;
        }

        ElfoLinkSymbol *sym = &graph->symbols[f->global_sym_id];
        sym->reloc_ref_count += f->reloc_refs;

        if (f->kind == FACT_UNDEF_GLOBAL) {
            sym->undef_ref_count++;
            record_ref_obj(sym, (int32_t)f->obj_idx);
        } else if (f->kind == FACT_UNDEF_WEAK) {
            sym->weak_undef_ref_count++;
            record_ref_obj(sym, (int32_t)f->obj_idx);
        } else if (f->kind == FACT_DEF_STRONG) {
            sym->strong_def_count++;
            record_def_obj(sym, (int32_t)f->obj_idx);
            if (sym->provider_obj < 0 || sym->provider_bind != ELFO_STB_GLOBAL ||
                sym->provider_shndx == ELFO_SHN_COMMON) {
                sym->provider_obj = (int32_t)f->obj_idx;
                sym->provider_sym_idx = f->sym_idx;
                sym->provider_bind = f->bind;
                sym->provider_type = f->type;
                sym->provider_vis = f->vis;
                sym->provider_shndx = f->shndx;
                sym->provider_size = f->size;
                sym->provider_align = f->align;
            }
        } else if (f->kind == FACT_DEF_WEAK) {
            sym->weak_def_count++;
            record_def_obj(sym, (int32_t)f->obj_idx);
            if (sym->provider_obj < 0 || sym->provider_shndx == ELFO_SHN_COMMON) {
                sym->provider_obj = (int32_t)f->obj_idx;
                sym->provider_sym_idx = f->sym_idx;
                sym->provider_bind = f->bind;
                sym->provider_type = f->type;
                sym->provider_vis = f->vis;
                sym->provider_shndx = f->shndx;
                sym->provider_size = f->size;
                sym->provider_align = f->align;
            }
        } else if (f->kind == FACT_DEF_COMMON) {
            sym->common_def_count++;
            record_def_obj(sym, (int32_t)f->obj_idx);
            if (sym->provider_obj < 0) {
                sym->provider_obj = (int32_t)f->obj_idx;
                sym->provider_sym_idx = f->sym_idx;
                sym->provider_bind = f->bind;
                sym->provider_type = f->type;
                sym->provider_vis = f->vis;
                sym->provider_shndx = f->shndx;
                sym->provider_size = f->size;
                sym->provider_align = f->align;
            } else if (sym->strong_def_count == 0u && sym->weak_def_count == 0u) {
                if (f->size > sym->provider_size) {
                    sym->provider_size = f->size;
                    sym->provider_obj = (int32_t)f->obj_idx;
                    sym->provider_sym_idx = f->sym_idx;
                }
                if (f->align > sym->provider_align) {
                    sym->provider_align = f->align;
                }
            }
        }
    }

    /* Pass 2: Classify every active symbol and emit linkage diagnostics */
    for (size_t s = 0u; s < graph->symbol_count; s++) {
        ElfoLinkSymbol *sym = &graph->symbols[s];
        bool any_activity = (sym->strong_def_count + sym->weak_def_count +
                             sym->common_def_count + sym->undef_ref_count +
                             sym->weak_undef_ref_count) > 0u;
        if (!any_activity) {
            continue;
        }

        if (sym->strong_def_count > 1u) {
            sym->sym_class = ELFO_LSYM_MULTI_STRONG;
            report->duplicate_strong_count++;
            const char *o0 = (sym->def_obj_count > 0u && sym->def_objs[0] >= 0)
                             ? graph->objects[sym->def_objs[0]].display_name : "?";
            const char *o1 = (sym->def_obj_count > 1u && sym->def_objs[1] >= 0)
                             ? graph->objects[sym->def_objs[1]].display_name : "?";
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Multiple strong definitions (%u) of '%s' (first in %s [obj#%d], also in %s [obj#%d])",
                     sym->strong_def_count, sym->name, o0, sym->def_objs[0], o1, sym->def_objs[1]);
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_OK,
                      "ELFO-LNK-DUP-SYMBOL", sym->name, o1, o0, "",
                      msg, "Keep one strong definition; mark others static, extern, or __attribute__((weak)).");
        } else if (sym->strong_def_count == 1u) {
            const char *prov = graph->objects[sym->provider_obj].display_name;
            if (sym->weak_def_count > 0u) {
                sym->sym_class = ELFO_LSYM_WEAK_OVERRIDDEN;
                report->weak_overridden_count++;
                char msg[192];
                snprintf(msg, sizeof(msg),
                         "Strong symbol '%s' in %s overrides %u weak definition(s)",
                         sym->name, prov, sym->weak_def_count);
                diag_push(report, ELFO_LINK_SEV_INFO, ELFO_OK,
                          "ELFO-LNK-WEAK-OVERRIDE", sym->name, "", prov, "",
                          msg, "Expected ELF weak override behavior; verify intended implementation wins.");
            } else {
                sym->sym_class = ELFO_LSYM_STRONG;
                report->strong_resolved_count++;
            }
            if (sym->common_def_count > 0u) {
                char msg[192];
                snprintf(msg, sizeof(msg),
                         "Strong definition of '%s' in %s overrides %u SHN_COMMON tentative(s)",
                         sym->name, prov, sym->common_def_count);
                diag_push(report, ELFO_LINK_SEV_INFO, ELFO_OK,
                          "ELFO-LNK-COMMON-OVERRIDE", sym->name, "", prov, "",
                          msg, "Prefer explicit 'extern' declarations instead of tentative definitions (-fno-common).");
            }
        } else if (sym->weak_def_count > 0u) {
            sym->sym_class = ELFO_LSYM_WEAK;
            report->weak_resolved_count++;
            if (sym->weak_def_count > 1u) {
                const char *prov = graph->objects[sym->provider_obj].display_name;
                char msg[192];
                snprintf(msg, sizeof(msg),
                         "Multiple weak definitions (%u) for '%s'; first in %s wins",
                         sym->weak_def_count, sym->name, prov);
                diag_push(report, ELFO_LINK_SEV_INFO, ELFO_OK,
                          "ELFO-LNK-MULTI-WEAK", sym->name, "", prov, "",
                          msg, "Ensure link order deterministically picks the desired weak symbol.");
            }
        } else if (sym->common_def_count > 1u) {
            sym->sym_class = ELFO_LSYM_MULTI_COMMON;
            report->common_symbol_count++;
            report->multi_common_count++;
            const char *o0 = (sym->def_obj_count > 0u && sym->def_objs[0] >= 0)
                             ? graph->objects[sym->def_objs[0]].display_name : "?";
            const char *o1 = (sym->def_obj_count > 1u && sym->def_objs[1] >= 0)
                             ? graph->objects[sym->def_objs[1]].display_name : "?";
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Multiple SHN_COMMON tentatives (%u) for '%s' (%s & %s; merged max size=%llu align=%llu)",
                     sym->common_def_count, sym->name, o0, o1,
                     (unsigned long long)sym->provider_size,
                     (unsigned long long)sym->provider_align);
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-MULTI-COMMON", sym->name, o1, o0, "",
                      msg, "Use 'extern' in headers and one definition (-fno-common prevents accidental merging).");
        } else if (sym->common_def_count == 1u) {
            sym->sym_class = ELFO_LSYM_COMMON;
            report->common_symbol_count++;
        } else if (sym->undef_ref_count > 0u) {
            sym->sym_class = ELFO_LSYM_UNRESOLVED;
            report->unresolved_symbol_count++;

            const char *cons = (sym->ref_obj_count > 0u && sym->ref_objs[0] >= 0)
                               ? graph->objects[sym->ref_objs[0]].display_name : "?";
            char ctx[96];
            ctx[0] = '\0';
            for (size_t fi = 0u; fi < fact_count; fi++) {
                if (facts[fi].global_sym_id == (uint32_t)s &&
                    facts[fi].kind == FACT_UNDEF_GLOBAL &&
                    facts[fi].has_reloc_ctx) {
                    snprintf(ctx, sizeof(ctx), "%.32s+0x%llx (%s)",
                             facts[fi].first_reloc_sec,
                             (unsigned long long)facts[fi].first_reloc_off,
                             elfo_x86_64_reloc_str(facts[fi].first_reloc_type));
                    break;
                }
            }
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Unresolved symbol '%s' referenced by %u object(s) (%s, %u reloc(s))",
                     sym->name, sym->undef_ref_count, cons, sym->reloc_ref_count);
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_OK,
                      "ELFO-LNK-UNRESOLVED", sym->name, cons, "", ctx,
                      msg, "Add defining .o/.a object to the link line or link required system library (-l...).");
        } else if (sym->weak_undef_ref_count > 0u) {
            sym->sym_class = ELFO_LSYM_WEAK_UNDEF;
            report->weak_undef_count++;
            const char *cons = (sym->ref_obj_count > 0u && sym->ref_objs[0] >= 0)
                               ? graph->objects[sym->ref_objs[0]].display_name : "?";
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Weak undefined symbol '%s' in %s (resolves to 0x0 if unprovided)",
                     sym->name, cons);
            diag_push(report, ELFO_LINK_SEV_INFO, ELFO_OK,
                      "ELFO-LNK-WEAK-UNDEF", sym->name, cons, "", "",
                      msg, "Weak reference does not block linking; guard call/access against NULL.");
        }
    }

    /* Pass 3: Build directed dependency edges (consumer_obj -> provider_obj) */
    for (size_t fi = 0u; fi < fact_count; fi++) {
        const ObjSymFact *f = &facts[fi];
        if (f->kind != FACT_UNDEF_GLOBAL && f->kind != FACT_UNDEF_WEAK) {
            continue;
        }
        const ElfoLinkObject *cons = &graph->objects[f->obj_idx];
        if (!cons->valid_elf || (cons->from_archive && !cons->archive_needed)) {
            continue;
        }
        const ElfoLinkSymbol *sym = &graph->symbols[f->global_sym_id];
        if (sym->provider_obj < 0 || (uint32_t)sym->provider_obj == f->obj_idx) {
            continue;
        }
        const ElfoLinkObject *prov = &graph->objects[sym->provider_obj];

        if (graph->edge_count >= ELFO_LINK_MAX_EDGES) {
            graph->truncated = true;
            break;
        }

        ElfoLinkEdge *e = &graph->edges[graph->edge_count++];
        memset(e, 0, sizeof(*e));
        e->consumer_obj = f->obj_idx;
        e->provider_obj = (uint32_t)sym->provider_obj;
        copy_str(e->symbol, sizeof(e->symbol), sym->name);
        e->crosses_archive = (cons->from_archive || prov->from_archive);
        e->order_inversion = (prov->from_archive && !prov->single_pass_extracted) ||
                             (prov->from_archive && prov->input_index < cons->input_index);
        e->reloc_count = f->reloc_refs;
    }
}

static bool cycle_already_recorded(const ElfoLinkGraph *graph, const uint32_t *seq, size_t len) {
    for (size_t c = 0u; c < graph->cycle_count; c++) {
        if (graph->cycles[c].length != len) {
            continue;
        }
        bool match = true;
        for (size_t i = 0u; i < len; i++) {
            if (graph->cycles[c].obj_indices[i] != seq[i]) {
                match = false;
                break;
            }
        }
        if (match) {
            return true;
        }
    }
    return false;
}

typedef struct {
    bool m[ELFO_LINK_MAX_OBJECTS][ELFO_LINK_MAX_OBJECTS];
} LinkAdjMatrix;

static void dfs_find_cycles(ElfoLinkGraph *graph,
                            const LinkAdjMatrix *adj,
                            uint32_t start,
                            uint32_t cur,
                            uint32_t *path,
                            size_t depth,
                            bool *on_path) {
    if (graph->cycle_count >= ELFO_LINK_MAX_CYCLES || depth >= 16u) {
        return;
    }
    for (size_t nxt = 0u; nxt < graph->object_count; nxt++) {
        if (!adj->m[cur][nxt]) {
            continue;
        }
        if (nxt == start && depth >= 2u) {
            if (!cycle_already_recorded(graph, path, depth)) {
                ElfoLinkCycle *cy = &graph->cycles[graph->cycle_count++];
                memset(cy, 0, sizeof(*cy));
                cy->length = depth;
                uint32_t first_arch_inp = UINT32_MAX;
                bool has_arch = false;
                bool multi_arch = false;
                bool has_non_single_pass = false;
                for (size_t k = 0u; k < depth; k++) {
                    cy->obj_indices[k] = path[k];
                    const ElfoLinkObject *co = &graph->objects[path[k]];
                    if (co->from_archive) {
                        has_arch = true;
                        if (!co->single_pass_extracted) {
                            has_non_single_pass = true;
                        }
                        if (first_arch_inp == UINT32_MAX) {
                            first_arch_inp = co->input_index;
                        } else if (co->input_index != first_arch_inp) {
                            multi_arch = true;
                        }
                    }
                }
                /* Archive boundary hazard if cycle spans multiple archives or stalls single-pass extraction */
                cy->crosses_archive_boundary = (multi_arch || (has_arch && has_non_single_pass));
            }
            continue;
        }
        if (nxt > start && !on_path[nxt]) {
            on_path[nxt] = true;
            path[depth] = (uint32_t)nxt;
            dfs_find_cycles(graph, adj, start, (uint32_t)nxt, path, depth + 1u, on_path);
            on_path[nxt] = false;
        }
    }
}

static void analyze_cycles_and_topo(ElfoLinkGraph *graph, ElfoLinkReport *report) {
    LinkAdjMatrix adj;
    memset(&adj, 0, sizeof(adj));

    for (size_t ei = 0u; ei < graph->edge_count; ei++) {
        uint32_t c = graph->edges[ei].consumer_obj;
        uint32_t p = graph->edges[ei].provider_obj;
        if (c < graph->object_count && p < graph->object_count && c != p) {
            adj.m[c][p] = true;
        }
    }

    /* Elementary cycle detection (canonicalized by smallest start vertex) */
    uint32_t path[16];
    bool on_path[ELFO_LINK_MAX_OBJECTS];
    memset(on_path, 0, sizeof(on_path));

    for (size_t start = 0u; start < graph->object_count; start++) {
        const ElfoLinkObject *so = &graph->objects[start];
        if (!so->valid_elf || (so->from_archive && !so->archive_needed)) {
            continue;
        }
        on_path[start] = true;
        path[0] = (uint32_t)start;
        dfs_find_cycles(graph, &adj, (uint32_t)start, (uint32_t)start, path, 1u, on_path);
        on_path[start] = false;
    }

    for (size_t c = 0u; c < graph->cycle_count; c++) {
        const ElfoLinkCycle *cy = &graph->cycles[c];
        char desc[192];
        size_t pos = 0u;
        for (size_t k = 0u; k < cy->length && pos + 8u < sizeof(desc); k++) {
            const char *dn = graph->objects[cy->obj_indices[k]].display_name;
            int w = snprintf(desc + pos, sizeof(desc) - pos, "%s%s",
                             dn, " -> ");
            if (w > 0) {
                pos += ((size_t)w < sizeof(desc) - pos) ? (size_t)w : (sizeof(desc) - pos - 1u);
            }
        }
        if (pos < sizeof(desc)) {
            snprintf(desc + pos, sizeof(desc) - pos, "%s",
                     graph->objects[cy->obj_indices[0]].display_name);
        }

        const char *o0 = graph->objects[cy->obj_indices[0]].display_name;
        const char *o1 = (cy->length > 1u) ? graph->objects[cy->obj_indices[1]].display_name : o0;
        char msg[192];
        if (cy->crosses_archive_boundary) {
            snprintf(msg, sizeof(msg), "Circular static archive dependency: %.140s", desc);
            diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_OK,
                      "ELFO-LNK-CYCLE", "", o0, o1, "",
                      msg, "Break cycle or wrap mutually dependent archives in -Wl,--start-group ... -Wl,--end-group.");
        } else {
            snprintf(msg, sizeof(msg), "Circular object symbol dependency: %.140s", desc);
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-CYCLE", "", o0, o1, "",
                      msg, "Consider refactoring mutual dependency to keep module graph acyclic.");
        }
    }

    /* Kahn topological ordering over active objects (consumers before providers) */
    uint32_t in_deg[ELFO_LINK_MAX_OBJECTS];
    bool active[ELFO_LINK_MAX_OBJECTS];
    bool emitted[ELFO_LINK_MAX_OBJECTS];
    memset(in_deg, 0, sizeof(in_deg));
    memset(active, 0, sizeof(active));
    memset(emitted, 0, sizeof(emitted));

    size_t active_total = 0u;
    for (size_t o = 0u; o < graph->object_count; o++) {
        const ElfoLinkObject *obj = &graph->objects[o];
        if (obj->valid_elf && (!obj->from_archive || obj->archive_needed)) {
            active[o] = true;
            active_total++;
        }
    }

    for (size_t u = 0u; u < graph->object_count; u++) {
        if (!active[u]) {
            continue;
        }
        for (size_t v = 0u; v < graph->object_count; v++) {
            if (active[v] && adj.m[u][v]) {
                in_deg[v]++;
            }
        }
    }

    while (graph->topo_count < active_total) {
        int32_t pick = -1;
        /* Prefer standalone .o before .a members among zero in-degree candidates */
        for (size_t o = 0u; o < graph->object_count; o++) {
            if (active[o] && !emitted[o] && in_deg[o] == 0u && !graph->objects[o].from_archive) {
                pick = (int32_t)o;
                break;
            }
        }
        if (pick < 0) {
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (active[o] && !emitted[o] && in_deg[o] == 0u) {
                    pick = (int32_t)o;
                    break;
                }
            }
        }
        if (pick < 0) {
            graph->topo_has_cycle = true;
            /* Deterministic tie-break for cyclic SCC so link order output stays complete */
            for (size_t o = 0u; o < graph->object_count; o++) {
                if (active[o] && !emitted[o]) {
                    pick = (int32_t)o;
                    break;
                }
            }
        }
        if (pick < 0) {
            break;
        }
        emitted[pick] = true;
        graph->topo_order[graph->topo_count++] = (uint32_t)pick;
        for (size_t v = 0u; v < graph->object_count; v++) {
            if (active[v] && adj.m[pick][v] && in_deg[v] > 0u) {
                in_deg[v]--;
            }
        }
    }

    /* Derive recommended CLI input order from topological consumer->provider order */
    bool inp_seen[ELFO_LINK_MAX_INPUTS];
    memset(inp_seen, 0, sizeof(inp_seen));
    for (size_t ti = 0u; ti < graph->topo_count; ti++) {
        uint32_t oidx = graph->topo_order[ti];
        uint32_t iidx = graph->objects[oidx].input_index;
        if (iidx < graph->input_count && !inp_seen[iidx]) {
            inp_seen[iidx] = true;
            graph->recommended_input_order[graph->recommended_input_count++] = iidx;
        }
    }
    for (size_t inp = 0u; inp < graph->input_count; inp++) {
        if (!inp_seen[inp]) {
            inp_seen[inp] = true;
            graph->recommended_input_order[graph->recommended_input_count++] = (uint32_t)inp;
        }
    }
}

static void emit_archive_and_entry_diagnostics(ElfoLinkGraph *graph,
                                               const ElfoLinkConfig *cfg,
                                               ElfoLinkReport *report) {
    /* Archive ordering errors: needed member was NOT extracted in single-pass left-to-right scan */
    for (size_t o = 0u; o < graph->object_count; o++) {
        const ElfoLinkObject *prov = &graph->objects[o];
        if (!prov->valid_elf || !prov->from_archive || !prov->archive_needed ||
            prov->single_pass_extracted) {
            continue;
        }
        report->archive_order_issues++;

        const char *cons_name = "<consumer>";
        const char *sym_name = "";
        for (size_t ei = 0u; ei < graph->edge_count; ei++) {
            if (graph->edges[ei].provider_obj == prov->obj_index) {
                cons_name = graph->objects[graph->edges[ei].consumer_obj].display_name;
                sym_name = graph->edges[ei].symbol;
                break;
            }
        }

        char msg[192];
        snprintf(msg, sizeof(msg),
                 "Archive member %s provides '%s' for %s, but %s appears too early on link line",
                 prov->display_name, sym_name[0] ? sym_name : "<sym>",
                 cons_name, prov->input_name);
        char hint[192];
        snprintf(hint, sizeof(hint),
                 "Place %s after %s on the link command, or use -Wl,--start-group ... -Wl,--end-group.",
                 prov->input_name, cons_name);
        diag_push(report, ELFO_LINK_SEV_ERROR, ELFO_OK,
                  "ELFO-LNK-ARCHIVE-ORDER", sym_name, cons_name, prov->display_name, "",
                  msg, hint);
    }

    /* Unused archive members summary per archive input */
    for (size_t i = 0u; i < graph->input_count; i++) {
        const ElfoLinkInputInfo *inp = &graph->inputs[i];
        if (inp->kind != ELFO_LINK_INPUT_ARCHIVE || inp->unused_member_count == 0u) {
            continue;
        }
        char msg[192];
        snprintf(msg, sizeof(msg),
                 "Archive %s has %u/%u unused member(s) not extracted by active objects",
                 base_name_ptr(inp->path), inp->unused_member_count, inp->member_count);
        diag_push(report, ELFO_LINK_SEV_INFO, ELFO_OK,
                  "ELFO-LNK-ARCHIVE-UNUSED", "", "", base_name_ptr(inp->path), "",
                  msg, "Normal static archive pruning; unused members are omitted from output.");
    }

    /* Executable stack note check on active objects */
    for (size_t o = 0u; o < graph->object_count; o++) {
        const ElfoLinkObject *obj = &graph->objects[o];
        if (!obj->valid_elf || (obj->from_archive && !obj->archive_needed)) {
            continue;
        }
        if (obj->exec_gnu_stack) {
            char msg[192];
            snprintf(msg, sizeof(msg),
                     "Object %s requests executable stack (.note.GNU-stack has SHF_EXECINSTR)",
                     obj->display_name);
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-EXEC-STACK", "", obj->display_name, "", "",
                      msg, "Recompile/assemble with -Wa,--noexecstack or link with -Wl,-z,noexecstack.");
        }
    }

    /* Entry symbol availability check */
    if (cfg->check_entry && cfg->entry_symbol[0] != '\0') {
        report->entry_checked = true;
        copy_str(report->entry_symbol, sizeof(report->entry_symbol), cfg->entry_symbol);

        int32_t found_idx = -1;
        bool has_main = false;
        for (size_t s = 0u; s < graph->symbol_count; s++) {
            const ElfoLinkSymbol *sym = &graph->symbols[s];
            if (sym->provider_obj >= 0) {
                if (strcmp(sym->name, cfg->entry_symbol) == 0) {
                    found_idx = (int32_t)s;
                }
                if (strcmp(sym->name, "main") == 0) {
                    has_main = true;
                }
            }
        }

        if (found_idx >= 0) {
            const ElfoLinkSymbol *esym = &graph->symbols[found_idx];
            report->entry_found = true;
            report->entry_obj_index = esym->provider_obj;
            if (esym->provider_type != ELFO_STT_FUNC && esym->provider_type != ELFO_STT_NOTYPE) {
                char msg[192];
                snprintf(msg, sizeof(msg),
                         "Entry symbol '%s' in %s has type %s (expected FUNC)",
                         cfg->entry_symbol,
                         graph->objects[esym->provider_obj].display_name,
                         elfo_sym_type_str(esym->provider_type));
                diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                          "ELFO-LNK-ENTRY-TYPE", cfg->entry_symbol, "",
                          graph->objects[esym->provider_obj].display_name, "",
                          msg, "Ensure entry symbol points to executable code (STT_FUNC).");
            }
        } else {
            report->entry_found = false;
            report->entry_obj_index = -1;
            bool explicit_entry = (strcmp(cfg->entry_symbol, "_start") != 0);
            ElfoLinkSeverity esev = explicit_entry ? ELFO_LINK_SEV_ERROR : ELFO_LINK_SEV_WARN;
            char msg[192];
            char hint[192];
            if (!explicit_entry && has_main) {
                snprintf(msg, sizeof(msg),
                         "Default entry '_start' not in inputs (hosted C 'main' is defined)");
                snprintf(hint, sizeof(hint),
                         "Pass '--entry main' for hosted object analysis or include CRT startup crt1.o.");
            } else {
                snprintf(msg, sizeof(msg),
                         "Entry symbol '%s' is not defined in any active input object",
                         cfg->entry_symbol);
                snprintf(hint, sizeof(hint),
                         "Define '%s' or specify an available entry symbol via '--entry <sym>'.",
                         cfg->entry_symbol);
            }
            diag_push(report, esev, ELFO_OK,
                      "ELFO-LNK-ENTRY-MISSING", cfg->entry_symbol, "", "", "",
                      msg, hint);
        }
    }
}

static void emit_reloc_intelligence(ElfoLinkGraph *graph,
                                    ElfoLinkReport *report,
                                    const ObjRelocSummary *obj_rel_sum) {
    bool any_active = false;
    for (size_t o = 0u; o < graph->object_count; o++) {
        if (graph->objects[o].valid_elf &&
            (!graph->objects[o].from_archive || graph->objects[o].archive_needed)) {
            any_active = true;
            break;
        }
    }

    for (size_t o = 0u; o < graph->object_count; o++) {
        const ElfoLinkObject *obj = &graph->objects[o];
        if (!obj->valid_elf) {
            continue;
        }
        if (any_active && obj->from_archive && !obj->archive_needed) {
            continue;
        }
        const ElfoLinkRelocStats *s = &obj_rel_sum[o].reloc_stats;
        graph->reloc_stats.total_relocs += s->total_relocs;
        graph->reloc_stats.pc_rel_count += s->pc_rel_count;
        graph->reloc_stats.abs_count += s->abs_count;
        graph->reloc_stats.got_tls_count += s->got_tls_count;
        graph->reloc_stats.other_count += s->other_count;
        graph->reloc_stats.undef_reloc_count += s->undef_reloc_count;
        graph->reloc_stats.non_pic_reloc_count += s->non_pic_reloc_count;
        graph->reloc_stats.textrel_risk_count += s->textrel_risk_count;
        graph->reloc_stats.oob_reloc_count += s->oob_reloc_count;
        graph->reloc_stats.unaligned_reloc_count += s->unaligned_reloc_count;
        graph->reloc_stats.signed32_risk_count += s->signed32_risk_count;
    }

    /* Compact note list to active objects and emit structured diagnostics */
    size_t kept = 0u;
    for (size_t ni = 0u; ni < graph->reloc_note_count; ni++) {
        ElfoLinkRelocNote note = graph->reloc_notes[ni];
        const ElfoLinkObject *obj = &graph->objects[note.obj_index];
        if (any_active && obj->from_archive && !obj->archive_needed) {
            continue;
        }
        graph->reloc_notes[kept++] = note;

        if (strcmp(note.kind, "OFFSET_OOB") == 0) {
            continue; /* Already emitted during object parsing */
        }

        char ctx[96];
        snprintf(ctx, sizeof(ctx), "%.32s+0x%llx (%s)",
                 note.target_name[0] ? note.target_name : note.section_name,
                 (unsigned long long)note.r_offset,
                 elfo_x86_64_reloc_str(note.r_type));

        if (strcmp(note.kind, "NON_PIC_ABS32") == 0) {
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-RELOC-NONPIC", note.sym_name, obj->display_name, "", ctx,
                      note.detail, "Recompile with -fPIC or -fPIE to emit PC-relative/GOT relocations.");
        } else if (strcmp(note.kind, "TEXTREL_RISK") == 0) {
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-TEXTREL-RISK", note.sym_name, obj->display_name, "", ctx,
                      note.detail, "Compile with -fPIC/-fPIE to avoid relocations against RO/RX sections.");
        } else if (strcmp(note.kind, "PC32_EXTERNAL") == 0) {
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-RELOC-PC32-EXT", note.sym_name, obj->display_name, "", ctx,
                      note.detail, "Compile with -fPIC so external references use PLT32 or GOTPCREL.");
        } else if (strcmp(note.kind, "SIGNED32_ADDEND") == 0) {
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-RELOC-ADDEND32", note.sym_name, obj->display_name, "", ctx,
                      note.detail, "Use 64-bit relocations or -mcmodel=medium/large for >2GiB offsets.");
        } else if (strcmp(note.kind, "UNALIGNED") == 0) {
            diag_push(report, ELFO_LINK_SEV_WARN, ELFO_OK,
                      "ELFO-LNK-RELOC-ALIGN", note.sym_name, obj->display_name, "", ctx,
                      note.detail, "Verify section/data alignment directives for relocation target.");
        }
    }
    graph->reloc_note_count = kept;
    report->reloc_stats = graph->reloc_stats;
}

ElfoStatus elfo_link_analyze(const ElfoLinkInput *inputs,
                             size_t input_count,
                             const ElfoLinkConfig *cfg,
                             ElfoLinkGraph *out_graph,
                             ElfoLinkReport *out_report,
                             ElfoLinkDiagnostic *diag_storage,
                             size_t diag_capacity) {
    if (!inputs || input_count == 0u || !out_graph || !out_report ||
        (!diag_storage && diag_capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }

    ElfoLinkConfig default_cfg;
    if (!cfg) {
        elfo_link_config_init(&default_cfg);
        cfg = &default_cfg;
    }

    memset(out_graph, 0, sizeof(*out_graph));
    memset(out_report, 0, sizeof(*out_report));
    out_report->items = diag_storage;
    out_report->capacity = diag_storage ? diag_capacity : 0u;

    if (input_count > ELFO_LINK_MAX_INPUTS) {
        out_graph->truncated = true;
        diag_push(out_report, ELFO_LINK_SEV_ERROR, ELFO_ERR_CAPACITY,
                  "ELFO-LNK-CAPACITY", "", "", "", "",
                  "Input file count exceeds ELFO_LINK_MAX_INPUTS",
                  "Limit input count or combine objects into static archives (.a).");
        out_report->verdict = ELFO_LINK_VERDICT_FAIL;
        return ELFO_ERR_CAPACITY;
    }

    ObjSymFact facts[ELFO_LINK_MAX_FACTS];
    size_t fact_count = 0u;
    ObjRelocSummary obj_rel_sum[ELFO_LINK_MAX_OBJECTS];
    memset(obj_rel_sum, 0, sizeof(obj_rel_sum));

    bool cap_warned = false;
    ElfoStatus first_err = ELFO_OK;

    out_graph->input_count = input_count;
    for (size_t i = 0u; i < input_count; i++) {
        ElfoLinkInputInfo *inp = &out_graph->inputs[i];
        inp->index = (uint32_t)i;
        copy_str(inp->path, sizeof(inp->path),
                 inputs[i].path ? inputs[i].path : "<buffer>");

        const ElfoBuffer *ibuf = &inputs[i].buf;
        if (!ibuf->data && ibuf->size > 0u) {
            diag_push(out_report, ELFO_LINK_SEV_ERROR, ELFO_ERR_INVALID_ARG,
                      "ELFO-LNK-BAD-INPUT", "", base_name_ptr(inp->path), "", "",
                      "Null data pointer in ElfoLinkInput",
                      "Provide valid ElfoBuffer slices for every input.");
            if (first_err == ELFO_OK) {
                first_err = ELFO_ERR_INVALID_ARG;
            }
            continue;
        }

        if (ibuf->size >= AR_MAGIC_LEN &&
            memcmp(ibuf->data, AR_MAGIC, AR_MAGIC_LEN) == 0) {
            out_report->archive_count++;
            ElfoStatus ast = parse_ar_archive(ibuf, (uint32_t)i, inp->path,
                                              out_graph, out_report,
                                              facts, &fact_count, obj_rel_sum,
                                              &cap_warned);
            if (ast != ELFO_OK && first_err == ELFO_OK) {
                first_err = ast;
            }
        } else if (ibuf->size >= AR_MAGIC_LEN &&
                   memcmp(ibuf->data, AR_THIN_MAGIC, AR_MAGIC_LEN) == 0) {
            inp->kind = ELFO_LINK_INPUT_ARCHIVE;
            out_report->archive_count++;
            diag_push(out_report, ELFO_LINK_SEV_ERROR, ELFO_ERR_BAD_ARCHIVE,
                      "ELFO-LNK-ARCHIVE-THIN", "", base_name_ptr(inp->path), "", "",
                      "Thin ar archive (!<thin>) is unsupported in self-contained buffer mode",
                      "Repackage archive without 'T' thin flag using 'ar rcs'.");
            if (first_err == ELFO_OK) {
                first_err = ELFO_ERR_BAD_ARCHIVE;
            }
        } else {
            inp->kind = ELFO_LINK_INPUT_OBJECT;
            inp->member_count = 1u;
            ElfoStatus ost = analyze_object_slice(ibuf, (uint32_t)i, inp->path, NULL,
                                                  false, 0ULL, out_graph, out_report,
                                                  facts, &fact_count, obj_rel_sum,
                                                  &cap_warned);
            inp->valid = (ost == ELFO_OK);
            if (ost == ELFO_OK) {
                inp->needed_member_count = 1u;
            }
            if (ost != ELFO_OK && first_err == ELFO_OK) {
                first_err = ost;
            }
        }
    }

    compute_archive_extraction(out_graph, cfg, facts, fact_count);
    resolve_symbols_and_edges(out_graph, out_report, facts, fact_count);
    analyze_cycles_and_topo(out_graph, out_report);
    emit_archive_and_entry_diagnostics(out_graph, cfg, out_report);
    emit_reloc_intelligence(out_graph, out_report, obj_rel_sum);

    out_report->total_inputs = (uint32_t)out_graph->input_count;
    out_report->total_objects = (uint32_t)out_graph->object_count;
    out_report->edge_count = (uint32_t)out_graph->edge_count;
    out_report->cycle_count = (uint32_t)out_graph->cycle_count;
    for (size_t o = 0u; o < out_graph->object_count; o++) {
        if (out_graph->objects[o].from_archive) {
            out_report->archive_members_total++;
            if (out_graph->objects[o].archive_needed) {
                out_report->archive_members_needed++;
            } else {
                out_report->archive_members_unused++;
            }
        }
    }

    if (out_report->error_count > 0u || first_err != ELFO_OK ||
        (cfg->strict && out_report->warn_count > 0u)) {
        out_report->verdict = ELFO_LINK_VERDICT_FAIL;
    } else if (out_report->warn_count > 0u) {
        out_report->verdict = ELFO_LINK_VERDICT_WARN;
    } else {
        out_report->verdict = ELFO_LINK_VERDICT_READY;
    }

    return first_err;
}
