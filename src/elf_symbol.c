#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static void copy_str_trunc(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, cap, "%s", src);
}

static bool decode_sym64_at(const ElfoBuffer *buf,
                           uint64_t base_off,
                           uint32_t index,
                           uint32_t sec_index,
                           bool is_dynamic,
                           ElfoSym *out) {
    memset(out, 0, sizeof(*out));
    out->index = index;
    out->section_index = sec_index;
    out->is_dynamic = is_dynamic;

    if (!elfo_range_in_bounds(buf->size, base_off, ELFO_SYM64_SIZE)) {
        return false;
    }
    if (!elfo_read_u32_le(buf, base_off + 0ULL, &out->st_name) ||
        !elfo_read_u8(buf, base_off + 4ULL, &out->st_info) ||
        !elfo_read_u8(buf, base_off + 5ULL, &out->st_other) ||
        !elfo_read_u16_le(buf, base_off + 6ULL, &out->st_shndx) ||
        !elfo_read_u64_le(buf, base_off + 8ULL, &out->st_value) ||
        !elfo_read_u64_le(buf, base_off + 16ULL, &out->st_size)) {
        return false;
    }

    out->bind = (uint8_t)(out->st_info >> 4);
    out->type = (uint8_t)(out->st_info & 0x0fu);
    out->visibility = (uint8_t)(out->st_other & 0x03u);
    out->resolved_shndx = (uint32_t)out->st_shndx;

    out->is_undef = (out->st_shndx == ELFO_SHN_UNDEF);
    out->is_defined = !out->is_undef;
    out->is_common = (out->st_shndx == ELFO_SHN_COMMON);
    out->is_abs = (out->st_shndx == ELFO_SHN_ABS);
    out->is_local = (out->bind == ELFO_STB_LOCAL);
    out->is_global = (out->bind == ELFO_STB_GLOBAL);
    out->is_weak = (out->bind == ELFO_STB_WEAK);
    out->uses_xindex = (out->st_shndx == ELFO_SHN_XINDEX);
    return true;
}

static bool decode_reloc64_at(const ElfoBuffer *buf,
                             uint64_t base_off,
                             uint32_t index,
                             uint32_t sec_index,
                             bool is_rela,
                             ElfoReloc *out) {
    memset(out, 0, sizeof(*out));
    out->index = index;
    out->section_index = sec_index;
    out->is_rela = is_rela;

    uint64_t need = is_rela ? ELFO_RELA64_SIZE : ELFO_REL64_SIZE;
    if (!elfo_range_in_bounds(buf->size, base_off, need)) {
        return false;
    }
    if (!elfo_read_u64_le(buf, base_off + 0ULL, &out->r_offset) ||
        !elfo_read_u64_le(buf, base_off + 8ULL, &out->r_info)) {
        return false;
    }
    if (is_rela) {
        uint64_t raw_addend = 0ULL;
        if (!elfo_read_u64_le(buf, base_off + 16ULL, &raw_addend)) {
            return false;
        }
        memcpy(&out->r_addend, &raw_addend, sizeof(out->r_addend));
    }

    out->sym_idx = (uint32_t)(out->r_info >> 32);
    out->r_type = (uint32_t)(out->r_info & 0xFFFFFFFFULL);
    return true;
}

static const ElfoShdr *find_symtab_shndx_section(const ElfoShdr *shdrs,
                                                   size_t shdr_count,
                                                   uint32_t symtab_idx) {
    for (size_t i = 0u; i < shdr_count; i++) {
        if (shdrs[i].sh_type == ELFO_SHT_SYMTAB_SHNDX &&
            shdrs[i].sh_link == symtab_idx) {
            return &shdrs[i];
        }
    }
    return NULL;
}

ElfoStatus elfo_parse_symbols(const ElfoBuffer *buf,
                              const ElfoHeader *hdr,
                              const ElfoShdr *shdrs,
                              size_t shdr_count,
                              ElfoSym *out_syms,
                              size_t sym_capacity,
                              size_t *out_sym_count,
                              ElfoSymbolSummary *out_summary,
                              ElfoFindingList *findings) {
    if (!buf || !hdr || (!shdrs && shdr_count > 0u) ||
        !out_sym_count || !out_summary || (!out_syms && sym_capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }

    *out_sym_count = 0u;
    memset(out_summary, 0, sizeof(*out_summary));

    ElfoStatus first_error = ELFO_OK;
    size_t stored = 0u;
    bool cap_reported = false;

    for (size_t sidx = 0u; sidx < shdr_count; sidx++) {
        const ElfoShdr *sec = &shdrs[sidx];
        if (sec->sh_type != ELFO_SHT_SYMTAB && sec->sh_type != ELFO_SHT_DYNSYM) {
            continue;
        }
        bool is_dynamic = (sec->sh_type == ELFO_SHT_DYNSYM);

        if (sec->sh_entsize < ELFO_SYM64_SIZE ||
            (sec->sh_size > 0ULL && (sec->sh_size % sec->sh_entsize) != 0ULL)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol section #%u (%.32s): invalid sh_entsize=%llu for sh_size=%llu",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>",
                     (unsigned long long)sec->sh_entsize,
                     (unsigned long long)sec->sh_size);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-ENTSIZE", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            continue;
        }

        uint64_t sec_end = 0ULL;
        if (!elfo_checked_add_u64(sec->sh_offset, sec->sh_size, &sec_end)) {
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-OVERFLOW",
                              "Symbol table offset + size overflows uint64");
            if (first_error == ELFO_OK) first_error = ELFO_ERR_OVERFLOW;
            continue;
        }
        if (sec->sh_size > 0ULL && sec_end > (uint64_t)buf->size) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol section #%u (%.32s) [0x%llx..0x%llx) exceeds file size (%zu)",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>",
                     (unsigned long long)sec->sh_offset,
                     (unsigned long long)sec_end, buf->size);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-TABLE-OOB", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_OUT_OF_BOUNDS;
            continue;
        }

        uint64_t count_u64 = (sec->sh_size > 0ULL) ? (sec->sh_size / sec->sh_entsize) : 0ULL;
        if (count_u64 > ELFO_MAX_SANE_SYMS) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol section #%u has %llu entries exceeding parser ceiling (%u)",
                     sec->index, (unsigned long long)count_u64, ELFO_MAX_SANE_SYMS);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-OVERSIZED", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            continue;
        }

        /* Linked STRTAB check */
        const ElfoShdr *strtab = NULL;
        bool strtab_ok = false;
        if ((size_t)sec->sh_link < shdr_count &&
            shdrs[sec->sh_link].sh_type == ELFO_SHT_STRTAB) {
            uint64_t st_end = 0ULL;
            strtab = &shdrs[sec->sh_link];
            if (elfo_checked_add_u64(strtab->sh_offset, strtab->sh_size, &st_end) &&
                st_end <= (uint64_t)buf->size) {
                strtab_ok = true;
            }
        }
        if (!strtab_ok) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol section #%u (%.32s): sh_link=%u is not a valid in-bounds STRTAB",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>", sec->sh_link);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-BAD-STRTAB", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
        }

        /* Optional SHT_SYMTAB_SHNDX table */
        const ElfoShdr *shndx_sec = find_symtab_shndx_section(shdrs, shdr_count, sec->index);
        bool shndx_valid = false;
        if (shndx_sec) {
            uint64_t xend = 0ULL;
            if ((shndx_sec->sh_entsize == 0ULL || shndx_sec->sh_entsize == 4ULL) &&
                (shndx_sec->sh_size % 4ULL) == 0ULL &&
                elfo_checked_add_u64(shndx_sec->sh_offset, shndx_sec->sh_size, &xend) &&
                xend <= (uint64_t)buf->size) {
                shndx_valid = true;
            } else {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "SHT_SYMTAB_SHNDX section #%u for symtab #%u is malformed or OOB",
                         shndx_sec->index, sec->index);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                  (int32_t)shndx_sec->index, shndx_sec->sh_offset,
                                  "ELFO-SYM-SHNDX-BAD", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            }
        }

        if ((uint64_t)sec->sh_info > count_u64) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Symbol section #%u (%.32s): sh_info=%u exceeds symbol count %llu",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>",
                     sec->sh_info, (unsigned long long)count_u64);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-SYM-BAD-INFO", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
        }

        for (uint64_t i = 0ULL; i < count_u64; i++) {
            uint64_t entry_off = sec->sh_offset + i * sec->sh_entsize;
            ElfoSym sym;
            if (!decode_sym64_at(buf, entry_off, (uint32_t)i, sec->index, is_dynamic, &sym)) {
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED,
                                  (int32_t)sec->index, entry_off, "ELFO-SYM-TRUNCATED",
                                  "Truncated Elf64_Sym entry");
                if (first_error == ELFO_OK) first_error = ELFO_ERR_TRUNCATED;
                break;
            }

            /* Resolve SHN_XINDEX via SHT_SYMTAB_SHNDX */
            if (sym.uses_xindex) {
                uint64_t xoff = 0ULL;
                uint64_t xabs = 0ULL;
                uint32_t ext_idx = 0u;
                if (!shndx_sec || !shndx_valid ||
                    !elfo_checked_mul_u64(i, 4ULL, &xoff) ||
                    (xoff + 4ULL) > shndx_sec->sh_size ||
                    !elfo_checked_add_u64(shndx_sec->sh_offset, xoff, &xabs) ||
                    !elfo_read_u32_le(buf, xabs, &ext_idx)) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Symbol #%llu in sec #%u uses SHN_XINDEX without valid SHT_SYMTAB_SHNDX entry",
                             (unsigned long long)i, sec->index);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                      (int32_t)sec->index, entry_off,
                                      "ELFO-SYM-XINDEX-MISSING", msg);
                    if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
                } else {
                    sym.resolved_shndx = ext_idx;
                }
            }

            /* Resolve symbol name */
            if (strtab_ok) {
                if (strtab->sh_size == 0ULL && sym.st_name == 0u) {
                    sym.name[0] = '\0';
                } else {
                    bool unterm = false;
                    ElfoStatus nst = elfo_read_string_table_entry(buf,
                                                                  strtab->sh_offset,
                                                                  strtab->sh_size,
                                                                  sym.st_name,
                                                                  sym.name,
                                                                  sizeof(sym.name),
                                                                  &unterm);
                    if (nst != ELFO_OK) {
                        char msg[160];
                        snprintf(msg, sizeof(msg),
                                 "Symbol #%llu in sec #%u: st_name=%u invalid in linked strtab (%s)",
                                 (unsigned long long)i, sec->index, sym.st_name,
                                 unterm ? "unterminated" : "out of bounds");
                        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                          (int32_t)sec->index, entry_off,
                                          unterm ? "ELFO-SYM-NAME-UNTERM" : "ELFO-SYM-NAME-OOB",
                                          msg);
                        if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
                    }
                }
            }

            /* STN_UNDEF (index 0) must be all-zero */
            if (i == (uint64_t)ELFO_STN_UNDEF) {
                if (sym.st_name != 0u || sym.st_info != 0u || sym.st_other != 0u ||
                    sym.st_shndx != 0u || sym.st_value != 0ULL || sym.st_size != 0ULL) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Symbol #0 (STN_UNDEF) in sec #%u is non-zero (shndx=%u val=0x%llx)",
                             sec->index, sym.st_shndx, (unsigned long long)sym.st_value);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                      (int32_t)sec->index, entry_off,
                                      "ELFO-SYM-UNDEF-NONZERO", msg);
                    if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
                }
            }

            /* Local-before-global ordering per sh_info */
            if (i < (uint64_t)sec->sh_info && sym.bind != ELFO_STB_LOCAL) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Symbol #%llu (%.32s) in sec #%u has bind=%s below sh_info=%u",
                         (unsigned long long)i, sym.name[0] ? sym.name : "<unnamed>",
                         sec->index, elfo_sym_bind_str(sym.bind), sec->sh_info);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                  (int32_t)sec->index, entry_off,
                                  "ELFO-SYM-ORDER-LOCAL", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            } else if (i >= (uint64_t)sec->sh_info && sym.bind == ELFO_STB_LOCAL) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Symbol #%llu (%.32s) in sec #%u has LOCAL binding at/above sh_info=%u",
                         (unsigned long long)i, sym.name[0] ? sym.name : "<unnamed>",
                         sec->index, sec->sh_info);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                  (int32_t)sec->index, entry_off,
                                  "ELFO-SYM-ORDER-GLOBAL", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            }

            /* st_shndx bounds check */
            if (sym.uses_xindex) {
                if (shndx_sec && shndx_valid && (size_t)sym.resolved_shndx >= shdr_count) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Symbol #%llu (%.32s): extended st_shndx=%u >= shdr_count (%zu)",
                             (unsigned long long)i, sym.name[0] ? sym.name : "<unnamed>",
                             sym.resolved_shndx, shdr_count);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                      (int32_t)sec->index, entry_off,
                                      "ELFO-SYM-SHNDX-OOB", msg);
                    if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
                }
            } else if (sym.st_shndx < ELFO_SHN_LORESERVE && (size_t)sym.st_shndx >= shdr_count) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Symbol #%llu (%.32s): st_shndx=%u >= shdr_count (%zu)",
                         (unsigned long long)i, sym.name[0] ? sym.name : "<unnamed>",
                         sym.st_shndx, shdr_count);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SYM,
                                  (int32_t)sec->index, entry_off,
                                  "ELFO-SYM-SHNDX-OOB", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SYM;
            }

            /* Summary counters */
            if (sym.is_dynamic) {
                out_summary->dynsym_count++;
            } else {
                out_summary->symtab_count++;
            }
            if (sym.is_undef) {
                out_summary->undef_count++;
            } else {
                out_summary->defined_count++;
            }
            if (sym.is_local) {
                out_summary->local_count++;
            } else if (sym.is_global) {
                out_summary->global_count++;
            } else if (sym.is_weak) {
                out_summary->weak_count++;
            }
            if (sym.is_common) {
                out_summary->common_count++;
            }
            if (sym.is_abs) {
                out_summary->abs_count++;
            }

            if (stored < sym_capacity) {
                out_syms[stored++] = sym;
            } else if (!cap_reported) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Caller symbol capacity (%zu) exceeded while decoding sec #%u",
                         sym_capacity, sec->index);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_CAPACITY,
                                  (int32_t)sec->index, entry_off,
                                  "ELFO-SYM-CAPACITY", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_CAPACITY;
                cap_reported = true;
            }
        }
    }

    *out_sym_count = stored;
    return first_error;
}

static void find_sym_slice_for_section(const ElfoSym *syms,
                                       size_t sym_count,
                                       uint32_t sec_index,
                                       size_t *out_start,
                                       size_t *out_len) {
    *out_start = 0u;
    *out_len = 0u;
    bool found = false;
    for (size_t i = 0u; i < sym_count; i++) {
        if (syms[i].section_index == sec_index) {
            if (!found) {
                *out_start = i;
                found = true;
            }
            (*out_len)++;
        } else if (found) {
            break;
        }
    }
}

ElfoStatus elfo_parse_relocations(const ElfoBuffer *buf,
                                  const ElfoHeader *hdr,
                                  const ElfoShdr *shdrs,
                                  size_t shdr_count,
                                  const ElfoSym *syms,
                                  size_t sym_count,
                                  ElfoReloc *out_relocs,
                                  size_t reloc_capacity,
                                  size_t *out_reloc_count,
                                  ElfoSymbolSummary *io_summary,
                                  ElfoFindingList *findings) {
    if (!buf || !hdr || (!shdrs && shdr_count > 0u) ||
        (!syms && sym_count > 0u) || !out_reloc_count ||
        (!out_relocs && reloc_capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }

    *out_reloc_count = 0u;
    if (io_summary) {
        io_summary->rela_count = 0u;
        io_summary->rel_count = 0u;
        io_summary->unresolved_reloc_count = 0u;
    }

    ElfoStatus first_error = ELFO_OK;
    size_t stored = 0u;
    bool cap_reported = false;

    for (size_t sidx = 0u; sidx < shdr_count; sidx++) {
        const ElfoShdr *sec = &shdrs[sidx];
        if (sec->sh_type != ELFO_SHT_RELA && sec->sh_type != ELFO_SHT_REL) {
            continue;
        }
        bool is_rela = (sec->sh_type == ELFO_SHT_RELA);
        uint64_t min_es = is_rela ? ELFO_RELA64_SIZE : ELFO_REL64_SIZE;

        if (sec->sh_entsize < min_es ||
            (sec->sh_size > 0ULL && (sec->sh_size % sec->sh_entsize) != 0ULL)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc section #%u (%.32s): invalid sh_entsize=%llu for sh_size=%llu",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>",
                     (unsigned long long)sec->sh_entsize,
                     (unsigned long long)sec->sh_size);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-ENTSIZE", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
            continue;
        }

        uint64_t sec_end = 0ULL;
        if (!elfo_checked_add_u64(sec->sh_offset, sec->sh_size, &sec_end)) {
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-OVERFLOW",
                              "Relocation table offset + size overflows uint64");
            if (first_error == ELFO_OK) first_error = ELFO_ERR_OVERFLOW;
            continue;
        }
        if (sec->sh_size > 0ULL && sec_end > (uint64_t)buf->size) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc section #%u (%.32s) [0x%llx..0x%llx) exceeds file size (%zu)",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>",
                     (unsigned long long)sec->sh_offset,
                     (unsigned long long)sec_end, buf->size);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-TABLE-OOB", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_OUT_OF_BOUNDS;
            continue;
        }

        uint64_t count_u64 = (sec->sh_size > 0ULL) ? (sec->sh_size / sec->sh_entsize) : 0ULL;
        if (count_u64 > ELFO_MAX_SANE_RELOCS) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc section #%u has %llu entries exceeding parser ceiling (%u)",
                     sec->index, (unsigned long long)count_u64, ELFO_MAX_SANE_RELOCS);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-OVERSIZED", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
            continue;
        }

        /* Linked symbol table check */
        bool symtab_valid = false;
        uint64_t linked_sym_total = 0ULL;
        if ((size_t)sec->sh_link < shdr_count) {
            const ElfoShdr *ls = &shdrs[sec->sh_link];
            if ((ls->sh_type == ELFO_SHT_SYMTAB || ls->sh_type == ELFO_SHT_DYNSYM) &&
                ls->sh_entsize >= ELFO_SYM64_SIZE) {
                symtab_valid = true;
                linked_sym_total = ls->sh_size / ls->sh_entsize;
            }
        }
        if (!symtab_valid) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Reloc section #%u (%.32s): sh_link=%u is not a valid SYMTAB/DYNSYM",
                     sec->index, sec->name[0] ? sec->name : "<unnamed>", sec->sh_link);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                              (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-BAD-LINK", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
        }

        /* sh_info target section check when sh_info != 0 */
        const ElfoShdr *target_sec = NULL;
        if (sec->sh_info != 0u) {
            if ((size_t)sec->sh_info >= shdr_count) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Reloc section #%u (%.32s): sh_info=%u exceeds section count (%zu)",
                         sec->index, sec->name[0] ? sec->name : "<unnamed>",
                         sec->sh_info, shdr_count);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                                  (int32_t)sec->index, sec->sh_offset, "ELFO-RELA-BAD-INFO", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
            } else {
                target_sec = &shdrs[sec->sh_info];
            }
        }

        size_t slice_start = 0u;
        size_t slice_len = 0u;
        if (symtab_valid) {
            find_sym_slice_for_section(syms, sym_count, sec->sh_link, &slice_start, &slice_len);
        }

        for (uint64_t i = 0ULL; i < count_u64; i++) {
            uint64_t entry_off = sec->sh_offset + i * sec->sh_entsize;
            ElfoReloc rel;
            if (!decode_reloc64_at(buf, entry_off, (uint32_t)i, sec->index, is_rela, &rel)) {
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED,
                                  (int32_t)sec->index, entry_off, "ELFO-RELA-TRUNCATED",
                                  "Truncated relocation entry");
                if (first_error == ELFO_OK) first_error = ELFO_ERR_TRUNCATED;
                break;
            }

            rel.target_shndx = sec->sh_info;
            rel.symtab_shndx = sec->sh_link;
            copy_str_trunc(rel.section_name, sizeof(rel.section_name),
                           sec->name[0] ? sec->name : "<unnamed>");
            if (target_sec) {
                copy_str_trunc(rel.target_name, sizeof(rel.target_name),
                               target_sec->name[0] ? target_sec->name : "<unnamed>");
            }

            /* Resolve symbol index against linked symtab */
            if (symtab_valid) {
                if ((uint64_t)rel.sym_idx >= linked_sym_total) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "Reloc #%llu in %.24s: sym_idx=%u >= symtab #%u count (%llu)",
                             (unsigned long long)i,
                             sec->name[0] ? sec->name : "<reloc>",
                             rel.sym_idx, sec->sh_link, (unsigned long long)linked_sym_total);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                                      (int32_t)sec->index, entry_off, "ELFO-RELA-SYM-OOB", msg);
                    if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
                    rel.sym_resolved = false;
                } else if (rel.sym_idx == ELFO_STN_UNDEF &&
                           (rel.r_type == ELFO_R_X86_64_NONE ||
                            rel.r_type == ELFO_R_X86_64_RELATIVE ||
                            rel.r_type == ELFO_R_X86_64_IRELATIVE)) {
                    rel.sym_resolved = true;
                    rel.sym_name[0] = '\0';
                } else if ((size_t)rel.sym_idx < slice_len &&
                           syms[slice_start + (size_t)rel.sym_idx].index == rel.sym_idx) {
                    const ElfoSym *sym = &syms[slice_start + (size_t)rel.sym_idx];
                    rel.sym_resolved = true;
                    if (sym->name[0] != '\0') {
                        copy_str_trunc(rel.sym_name, sizeof(rel.sym_name), sym->name);
                    } else if (sym->type == ELFO_STT_SECTION &&
                               (size_t)sym->resolved_shndx < shdr_count &&
                               shdrs[sym->resolved_shndx].name[0] != '\0') {
                        copy_str_trunc(rel.sym_name, sizeof(rel.sym_name),
                                       shdrs[sym->resolved_shndx].name);
                    }
                }
            }

            /* Validate r_offset vs target section size on ET_REL objects */
            if (hdr->e_type == ELFO_ET_REL && sec->sh_info != 0u && target_sec != NULL) {
                if (rel.r_offset >= target_sec->sh_size) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "ET_REL reloc #%llu in %.24s: r_offset=0x%llx >= target %.24s size=0x%llx",
                             (unsigned long long)i,
                             sec->name[0] ? sec->name : "<reloc>",
                             (unsigned long long)rel.r_offset,
                             target_sec->name[0] ? target_sec->name : "<target>",
                             (unsigned long long)target_sec->sh_size);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_RELOC,
                                      (int32_t)sec->index, entry_off,
                                      "ELFO-RELA-OFFSET-OOB", msg);
                    if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_RELOC;
                }
            }

            if (io_summary) {
                if (is_rela) {
                    io_summary->rela_count++;
                } else {
                    io_summary->rel_count++;
                }
                if (!rel.sym_resolved) {
                    io_summary->unresolved_reloc_count++;
                }
            }

            if (stored < reloc_capacity) {
                out_relocs[stored++] = rel;
            } else if (!cap_reported) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Caller relocation capacity (%zu) exceeded while decoding sec #%u",
                         reloc_capacity, sec->index);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_CAPACITY,
                                  (int32_t)sec->index, entry_off,
                                  "ELFO-RELA-CAPACITY", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_CAPACITY;
                cap_reported = true;
            }
        }
    }

    *out_reloc_count = stored;
    return first_error;
}

ElfoStatus elfo_inspect_complete(const ElfoBuffer *buf,
                                 ElfoHeader *out_hdr,
                                 ElfoPhdr *out_phdrs,
                                 size_t phdr_capacity,
                                 size_t *out_phdr_count,
                                 ElfoProgramSummary *out_summary,
                                 ElfoShdr *out_shdrs,
                                 size_t shdr_capacity,
                                 size_t *out_shdr_count,
                                 ElfoSectionSummary *out_sec_summary,
                                 ElfoSym *out_syms,
                                 size_t sym_capacity,
                                 size_t *out_sym_count,
                                 ElfoReloc *out_relocs,
                                 size_t reloc_capacity,
                                 size_t *out_reloc_count,
                                 ElfoSymbolSummary *out_sym_summary,
                                 ElfoFindingList *findings) {
    if (!buf || !out_hdr || !out_phdr_count || !out_summary ||
        !out_shdr_count || !out_sec_summary ||
        !out_sym_count || !out_reloc_count || !out_sym_summary) {
        return ELFO_ERR_INVALID_ARG;
    }

    *out_sym_count = 0u;
    *out_reloc_count = 0u;
    memset(out_sym_summary, 0, sizeof(*out_sym_summary));

    ElfoStatus full_st = elfo_inspect_full(buf, out_hdr, out_phdrs, phdr_capacity,
                                           out_phdr_count, out_summary,
                                           out_shdrs, shdr_capacity, out_shdr_count,
                                           out_sec_summary, findings);
    if (*out_shdr_count == 0u) {
        return full_st;
    }

    ElfoStatus sym_st = elfo_parse_symbols(buf, out_hdr, out_shdrs, *out_shdr_count,
                                           out_syms, sym_capacity, out_sym_count,
                                           out_sym_summary, findings);
    ElfoStatus rel_st = elfo_parse_relocations(buf, out_hdr, out_shdrs, *out_shdr_count,
                                               out_syms, *out_sym_count,
                                               out_relocs, reloc_capacity, out_reloc_count,
                                               out_sym_summary, findings);

    if (full_st != ELFO_OK) {
        return full_st;
    }
    if (sym_st != ELFO_OK) {
        return sym_st;
    }
    return rel_st;
}
