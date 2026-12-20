#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static bool sh_is_power_of_two_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

static bool sh_ranges_overlap_u64(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return (a0 < b1) && (b0 < a1);
}

static bool decode_shdr_at(const ElfoBuffer *buf,
                           uint64_t base_off,
                           uint32_t index,
                           ElfoShdr *out) {
    memset(out, 0, sizeof(*out));
    out->index = index;
    if (!elfo_range_in_bounds(buf->size, base_off, ELFO_SHDR64_SIZE)) {
        return false;
    }
    if (!elfo_read_u32_le(buf, base_off + 0ULL, &out->sh_name) ||
        !elfo_read_u32_le(buf, base_off + 4ULL, &out->sh_type) ||
        !elfo_read_u64_le(buf, base_off + 8ULL, &out->sh_flags) ||
        !elfo_read_u64_le(buf, base_off + 16ULL, &out->sh_addr) ||
        !elfo_read_u64_le(buf, base_off + 24ULL, &out->sh_offset) ||
        !elfo_read_u64_le(buf, base_off + 32ULL, &out->sh_size) ||
        !elfo_read_u32_le(buf, base_off + 40ULL, &out->sh_link) ||
        !elfo_read_u32_le(buf, base_off + 44ULL, &out->sh_info) ||
        !elfo_read_u64_le(buf, base_off + 48ULL, &out->sh_addralign) ||
        !elfo_read_u64_le(buf, base_off + 56ULL, &out->sh_entsize)) {
        return false;
    }
    return true;
}

ElfoStatus elfo_read_string_table_entry(const ElfoBuffer *buf,
                                        uint64_t strtab_offset,
                                        uint64_t strtab_size,
                                        uint32_t str_offset,
                                        char *out,
                                        size_t out_cap,
                                        bool *out_unterminated) {
    if (out_unterminated) {
        *out_unterminated = false;
    }
    if (!buf || !out || out_cap == 0u) {
        return ELFO_ERR_INVALID_ARG;
    }
    out[0] = '\0';

    uint64_t tbl_end = 0ULL;
    if (!elfo_checked_add_u64(strtab_offset, strtab_size, &tbl_end)) {
        return ELFO_ERR_OVERFLOW;
    }
    if (tbl_end > (uint64_t)buf->size) {
        return ELFO_ERR_OUT_OF_BOUNDS;
    }
    if ((uint64_t)str_offset >= strtab_size) {
        return ELFO_ERR_OUT_OF_BOUNDS;
    }

    uint64_t start = strtab_offset + (uint64_t)str_offset;
    uint64_t remain = strtab_size - (uint64_t)str_offset;
    size_t copied = 0u;
    bool terminated = false;
    for (uint64_t i = 0ULL; i < remain; i++) {
        uint8_t ch = 0u;
        if (!elfo_read_u8(buf, start + i, &ch)) {
            return ELFO_ERR_OUT_OF_BOUNDS;
        }
        if (ch == 0u) {
            terminated = true;
            break;
        }
        if (copied + 1u < out_cap) {
            out[copied++] = (ch >= 32u && ch <= 126u) ? (char)ch : '.';
        }
    }
    out[copied] = '\0';
    if (!terminated) {
        if (out_unterminated) {
            *out_unterminated = true;
        }
        return ELFO_ERR_BAD_SHDR;
    }
    return ELFO_OK;
}

ElfoStatus elfo_parse_section_headers(const ElfoBuffer *buf,
                                      const ElfoHeader *hdr,
                                      ElfoShdr *out_shdrs,
                                      size_t shdr_capacity,
                                      size_t *out_count,
                                      uint32_t *out_effective_shstrndx,
                                      bool *out_extended_shnum,
                                      bool *out_extended_shstrndx,
                                      ElfoFindingList *findings) {
    if (!buf || !hdr || !out_count) {
        return ELFO_ERR_INVALID_ARG;
    }
    *out_count = 0u;
    if (out_effective_shstrndx) {
        *out_effective_shstrndx = hdr->e_shstrndx;
    }
    if (out_extended_shnum) {
        *out_extended_shnum = false;
    }
    if (out_extended_shstrndx) {
        *out_extended_shstrndx = false;
    }

    if (hdr->e_shnum == 0u && hdr->e_shoff == 0ULL) {
        return ELFO_OK;
    }

    if (hdr->e_shoff == 0ULL && hdr->e_shnum > 0u) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, -1, 40ULL,
                          "ELFO-SHDR-NULL-OFF",
                          "e_shnum is non-zero while e_shoff is 0");
        return ELFO_ERR_BAD_SHDR;
    }

    if (hdr->e_shoff < ELFO_EHDR64_SIZE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Section header table offset 0x%llx overlaps ELF64 header",
                 (unsigned long long)hdr->e_shoff);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, -1, hdr->e_shoff,
                          "ELFO-SHDR-OVERLAP-HDR", msg);
        return ELFO_ERR_BAD_SHDR;
    }

    if (hdr->e_shentsize != ELFO_SHDR64_SIZE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Invalid e_shentsize=%u (expected %u for ELF64)",
                 hdr->e_shentsize, ELFO_SHDR64_SIZE);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, -1, 58ULL,
                          "ELFO-SHDR-ENTSIZE-HDR", msg);
        return ELFO_ERR_BAD_SHDR;
    }

    if (!elfo_range_in_bounds(buf->size, hdr->e_shoff, ELFO_SHDR64_SIZE)) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS, -1, hdr->e_shoff,
                          "ELFO-SHDR-OOB",
                          "Section header #0 lies outside file boundaries");
        return ELFO_ERR_OUT_OF_BOUNDS;
    }

    ElfoShdr sh0;
    if (!decode_shdr_at(buf, hdr->e_shoff, 0u, &sh0)) {
        return ELFO_ERR_OUT_OF_BOUNDS;
    }

    uint64_t eff_shnum = (uint64_t)hdr->e_shnum;
    bool ext_shnum = false;
    if (eff_shnum == 0ULL && hdr->e_shoff != 0ULL) {
        eff_shnum = sh0.sh_size;
        ext_shnum = true;
        if (out_extended_shnum) {
            *out_extended_shnum = true;
        }
        if (eff_shnum == 0ULL) {
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, 0, hdr->e_shoff,
                              "ELFO-SHDR-XNUM-ZERO",
                              "Extended section numbering (e_shnum=0, e_shoff!=0) has sh_size=0 in SHDR #0");
            return ELFO_ERR_BAD_SHDR;
        }
    }

    uint32_t eff_shstrndx = (uint32_t)hdr->e_shstrndx;
    bool ext_shstr = false;
    if (hdr->e_shstrndx == ELFO_SHN_XINDEX) {
        eff_shstrndx = sh0.sh_link;
        ext_shstr = true;
        if (out_extended_shstrndx) {
            *out_extended_shstrndx = true;
        }
    }
    if (out_effective_shstrndx) {
        *out_effective_shstrndx = eff_shstrndx;
    }

    if (eff_shnum > ELFO_MAX_SANE_SHNUM) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Section count %llu exceeds parser sanity limit (%u)",
                 (unsigned long long)eff_shnum, ELFO_MAX_SANE_SHNUM);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, -1, 60ULL,
                          "ELFO-SHDR-OVERSIZED", msg);
        return ELFO_ERR_BAD_SHDR;
    }

    uint64_t table_bytes = 0ULL;
    uint64_t table_end = 0ULL;
    if (!elfo_checked_mul_u64(eff_shnum, (uint64_t)hdr->e_shentsize, &table_bytes) ||
        !elfo_checked_add_u64(hdr->e_shoff, table_bytes, &table_end)) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW, -1, hdr->e_shoff,
                          "ELFO-SHDR-OVERFLOW",
                          "Section header table size calculation overflows uint64");
        return ELFO_ERR_OVERFLOW;
    }

    if (table_end > (uint64_t)buf->size) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Section header table [0x%llx..0x%llx) exceeds file size (%zu bytes)",
                 (unsigned long long)hdr->e_shoff,
                 (unsigned long long)table_end,
                 buf->size);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS, -1, hdr->e_shoff,
                          "ELFO-SHDR-TABLE-OOB", msg);
        return ELFO_ERR_OUT_OF_BOUNDS;
    }

    if ((size_t)eff_shnum > shdr_capacity || !out_shdrs) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Section header count %llu exceeds caller capacity (%zu)",
                 (unsigned long long)eff_shnum, shdr_capacity);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_CAPACITY, -1, hdr->e_shoff,
                          "ELFO-SHDR-CAPACITY", msg);
        return ELFO_ERR_CAPACITY;
    }

    for (size_t i = 0u; i < (size_t)eff_shnum; i++) {
        uint64_t off = hdr->e_shoff + (uint64_t)i * (uint64_t)hdr->e_shentsize;
        if (!decode_shdr_at(buf, off, (uint32_t)i, &out_shdrs[i])) {
            return ELFO_ERR_OUT_OF_BOUNDS;
        }
    }
    *out_count = (size_t)eff_shnum;

    /* Resolve section names using validated .shstrtab if present */
    if (eff_shstrndx != ELFO_SHN_UNDEF) {
        if ((uint64_t)eff_shstrndx >= eff_shnum) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "%se_shstrndx=%u is out of bounds for shnum=%llu",
                     ext_shstr ? "Extended " : "",
                     eff_shstrndx, (unsigned long long)eff_shnum);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR, -1,
                              ext_shnum ? hdr->e_shoff : 62ULL,
                              "ELFO-SHDR-BAD-SHSTRNDX", msg);
            return ELFO_ERR_BAD_SHDR;
        }
        const ElfoShdr *shstr = &out_shdrs[eff_shstrndx];
        if (shstr->sh_type != ELFO_SHT_STRTAB) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "shstrtab section #%u has type %s (%u), expected STRTAB",
                     eff_shstrndx, elfo_shtype_str(shstr->sh_type), shstr->sh_type);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                              (int32_t)eff_shstrndx, shstr->sh_offset,
                              "ELFO-SHDR-SHSTR-TYPE", msg);
            return ELFO_ERR_BAD_SHDR;
        }
        uint64_t st_end = 0ULL;
        if (!elfo_checked_add_u64(shstr->sh_offset, shstr->sh_size, &st_end) ||
            st_end > (uint64_t)buf->size) {
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS,
                              (int32_t)eff_shstrndx, shstr->sh_offset,
                              "ELFO-SHDR-SHSTR-OOB",
                              ".shstrtab range overflows or exceeds file size");
            return ELFO_ERR_OUT_OF_BOUNDS;
        }

        for (size_t i = 0u; i < (size_t)eff_shnum; i++) {
            bool unterm = false;
            ElfoStatus nst = elfo_read_string_table_entry(buf, shstr->sh_offset, shstr->sh_size,
                                                          out_shdrs[i].sh_name,
                                                          out_shdrs[i].name,
                                                          sizeof(out_shdrs[i].name),
                                                          &unterm);
            if (nst != ELFO_OK) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%zu sh_name=%u invalid in .shstrtab (%s)",
                         i, out_shdrs[i].sh_name,
                         unterm ? "unterminated string" : "out of bounds");
                elfo_finding_push(findings, ELFO_SEV_ERROR, nst, (int32_t)i,
                                  shstr->sh_offset,
                                  unterm ? "ELFO-SHDR-STRTAB-UNTERM" : "ELFO-SHDR-BAD-NAME",
                                  msg);
            }
        }
    } else if (ext_shnum) {
        (void)ext_shnum;
    }

    return ELFO_OK;
}

ElfoStatus elfo_validate_section_headers(const ElfoBuffer *buf,
                                         const ElfoHeader *hdr,
                                         const ElfoShdr *shdrs,
                                         size_t shdr_count,
                                         uint32_t effective_shstrndx,
                                         bool extended_shnum,
                                         bool extended_shstrndx,
                                         ElfoSectionSummary *out_summary,
                                         ElfoFindingList *findings) {
    if (!buf || !hdr || (!shdrs && shdr_count > 0u) || !out_summary) {
        return ELFO_ERR_INVALID_ARG;
    }

    memset(out_summary, 0, sizeof(*out_summary));
    out_summary->total_count = (uint32_t)shdr_count;
    out_summary->effective_shnum = (uint32_t)shdr_count;
    out_summary->effective_shstrndx = effective_shstrndx;
    out_summary->extended_shnum = extended_shnum;
    out_summary->extended_shstrndx = extended_shstrndx;
    out_summary->has_shstrtab = (shdr_count > 0u && effective_shstrndx != ELFO_SHN_UNDEF &&
                                 (size_t)effective_shstrndx < shdr_count &&
                                 shdrs[effective_shstrndx].sh_type == ELFO_SHT_STRTAB);

    ElfoStatus first_error = ELFO_OK;
    bool va_valid_arr[ELFO_MAX_SANE_SHNUM];
    bool file_valid_arr[ELFO_MAX_SANE_SHNUM];
    size_t track_lim = (shdr_count <= ELFO_MAX_SANE_SHNUM) ? shdr_count : ELFO_MAX_SANE_SHNUM;

    for (size_t i = 0u; i < track_lim; i++) {
        const ElfoShdr *s = &shdrs[i];
        va_valid_arr[i] = false;
        file_valid_arr[i] = false;

        switch (s->sh_type) {
        case ELFO_SHT_PROGBITS: out_summary->progbits_count++; break;
        case ELFO_SHT_NOBITS:   out_summary->nobits_count++;   break;
        case ELFO_SHT_SYMTAB:   out_summary->symtab_count++;   out_summary->has_symtab = true; break;
        case ELFO_SHT_DYNSYM:   out_summary->dynsym_count++;   out_summary->has_dynsym = true; break;
        case ELFO_SHT_STRTAB:   out_summary->strtab_count++;   break;
        case ELFO_SHT_RELA:     out_summary->rela_count++;     break;
        case ELFO_SHT_REL:      out_summary->rel_count++;      break;
        default: break;
        }

        if (strcmp(s->name, ".text") == 0)   out_summary->has_text = true;
        if (strcmp(s->name, ".data") == 0)   out_summary->has_data = true;
        if (strcmp(s->name, ".rodata") == 0) out_summary->has_rodata = true;
        if (strcmp(s->name, ".bss") == 0)    out_summary->has_bss = true;

        /* 1. File span validation (SHT_NOBITS consumes 0 file bytes by spec) */
        if (s->sh_type != ELFO_SHT_NULL && s->sh_type != ELFO_SHT_NOBITS) {
            uint64_t fend = 0ULL;
            if (!elfo_checked_add_u64(s->sh_offset, s->sh_size, &fend)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): sh_offset + sh_size overflows uint64",
                         s->index, s->name[0] ? s->name : "<unnamed>");
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                                  (int32_t)s->index, s->sh_offset, "ELFO-SHDR-OVERFLOW", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_OVERFLOW;
            } else if (s->sh_size > 0ULL && fend > (uint64_t)buf->size) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): file range [0x%llx..0x%llx) exceeds file size (%zu)",
                         s->index, s->name[0] ? s->name : "<unnamed>",
                         (unsigned long long)s->sh_offset,
                         (unsigned long long)fend, buf->size);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS,
                                  (int32_t)s->index, s->sh_offset, "ELFO-SHDR-OOB", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_OUT_OF_BOUNDS;
            } else if (s->sh_size > 0ULL) {
                file_valid_arr[i] = true;
            }
        }

        /* 2. Virtual address & permission validation */
        if ((s->sh_flags & ELFO_SHF_ALLOC) != 0ULL) {
            uint64_t va_end = 0ULL;
            if (!elfo_checked_add_u64(s->sh_addr, s->sh_size, &va_end)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): sh_addr + sh_size overflows uint64",
                         s->index, s->name[0] ? s->name : "<unnamed>");
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                                  (int32_t)s->index, s->sh_addr, "ELFO-SHDR-VA-OVERFLOW", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_OVERFLOW;
            } else if (s->sh_size > 0ULL && (s->sh_flags & ELFO_SHF_TLS) == 0ULL) {
                va_valid_arr[i] = true;
            }

            if ((s->sh_flags & (ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR)) ==
                (ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR)) {
                char msg[160];
                out_summary->alloc_wx_count++;
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): ALLOC section is both writable and executable (W+X)",
                         s->index, s->name[0] ? s->name : "<unnamed>");
                elfo_finding_push(findings, ELFO_SEV_SECURITY, ELFO_ERR_BAD_SHDR,
                                  (int32_t)s->index, s->sh_offset, "ELFO-SHDR-WX", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
            }
        }

        /* 3. Alignment validation */
        if (s->sh_addralign > 1ULL && !sh_is_power_of_two_u64(s->sh_addralign)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Section #%u (%.32s): non-power-of-two sh_addralign 0x%llx",
                     s->index, s->name[0] ? s->name : "<unnamed>",
                     (unsigned long long)s->sh_addralign);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                              (int32_t)s->index, s->sh_offset, "ELFO-SHDR-BAD-ALIGN", msg);
            if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
        } else if ((s->sh_flags & ELFO_SHF_ALLOC) != 0ULL &&
                   s->sh_addralign > 1ULL && s->sh_addr != 0ULL &&
                   (s->sh_addr % s->sh_addralign) != 0ULL) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Section #%u (%.32s): sh_addr 0x%llx misaligned for align 0x%llx",
                     s->index, s->name[0] ? s->name : "<unnamed>",
                     (unsigned long long)s->sh_addr,
                     (unsigned long long)s->sh_addralign);
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK,
                              (int32_t)s->index, s->sh_addr, "ELFO-SHDR-UNALIGNED-VA", msg);
        }

        /* 4. Type-specific entry size & link checks */
        if (s->sh_type == ELFO_SHT_SYMTAB || s->sh_type == ELFO_SHT_DYNSYM ||
            s->sh_type == ELFO_SHT_RELA || s->sh_type == ELFO_SHT_REL) {
            uint64_t min_es = (s->sh_type == ELFO_SHT_REL) ? 16ULL : 24ULL;
            if (s->sh_entsize < min_es ||
                (s->sh_size > 0ULL && (s->sh_size % s->sh_entsize) != 0ULL)) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): %s has invalid sh_entsize=%llu for sh_size=%llu",
                         s->index, s->name[0] ? s->name : "<unnamed>",
                         elfo_shtype_str(s->sh_type),
                         (unsigned long long)s->sh_entsize,
                         (unsigned long long)s->sh_size);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                                  (int32_t)s->index, s->sh_offset, "ELFO-SHDR-ENTSIZE", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
            }
            if ((size_t)s->sh_link >= shdr_count) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "Section #%u (%.32s): sh_link=%u exceeds section count (%zu)",
                         s->index, s->name[0] ? s->name : "<unnamed>",
                         s->sh_link, shdr_count);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                                  (int32_t)s->index, s->sh_offset, "ELFO-SHDR-BAD-LINK", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
            }
        }

        if (s->sh_type == ELFO_SHT_STRTAB && file_valid_arr[i] && s->sh_size > 0ULL) {
            uint8_t last_b = 0xffu;
            if (elfo_read_u8(buf, s->sh_offset + s->sh_size - 1ULL, &last_b) && last_b != 0u) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "STRTAB section #%u (%.32s) is not NUL-terminated",
                         s->index, s->name[0] ? s->name : "<unnamed>");
                elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK,
                                  (int32_t)s->index, s->sh_offset,
                                  "ELFO-SHDR-STRTAB-UNTERM", msg);
            }
        }
    }

    /* 5. Pairwise file & virtual address overlap checks */
    for (size_t i = 0u; i < track_lim; i++) {
        for (size_t j = i + 1u; j < track_lim; j++) {
            if (file_valid_arr[i] && file_valid_arr[j] &&
                sh_ranges_overlap_u64(shdrs[i].sh_offset,
                                      shdrs[i].sh_offset + shdrs[i].sh_size,
                                      shdrs[j].sh_offset,
                                      shdrs[j].sh_offset + shdrs[j].sh_size)) {
                char msg[160];
                out_summary->file_overlap_count++;
                snprintf(msg, sizeof(msg),
                         "Section #%zu (%.20s) and #%zu (%.20s) file ranges overlap",
                         i, shdrs[i].name[0] ? shdrs[i].name : "-",
                         j, shdrs[j].name[0] ? shdrs[j].name : "-");
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                                  (int32_t)i, shdrs[i].sh_offset,
                                  "ELFO-SHDR-FILE-OVERLAP", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
            }

            if (va_valid_arr[i] && va_valid_arr[j] &&
                shdrs[i].sh_addr != 0ULL && shdrs[j].sh_addr != 0ULL &&
                sh_ranges_overlap_u64(shdrs[i].sh_addr,
                                      shdrs[i].sh_addr + shdrs[i].sh_size,
                                      shdrs[j].sh_addr,
                                      shdrs[j].sh_addr + shdrs[j].sh_size)) {
                char msg[160];
                out_summary->va_overlap_count++;
                snprintf(msg, sizeof(msg),
                         "ALLOC sections #%zu (%.20s) and #%zu (%.20s) VA ranges overlap",
                         i, shdrs[i].name[0] ? shdrs[i].name : "-",
                         j, shdrs[j].name[0] ? shdrs[j].name : "-");
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_SHDR,
                                  (int32_t)i, shdrs[i].sh_addr,
                                  "ELFO-SHDR-VA-OVERLAP", msg);
                if (first_error == ELFO_OK) first_error = ELFO_ERR_BAD_SHDR;
            }
        }
    }

    return first_error;
}

ElfoStatus elfo_inspect_full(const ElfoBuffer *buf,
                             ElfoHeader *out_hdr,
                             ElfoPhdr *out_phdrs,
                             size_t phdr_capacity,
                             size_t *out_phdr_count,
                             ElfoProgramSummary *out_summary,
                             ElfoShdr *out_shdrs,
                             size_t shdr_capacity,
                             size_t *out_shdr_count,
                             ElfoSectionSummary *out_sec_summary,
                             ElfoFindingList *findings) {
    if (!buf || !out_hdr || !out_phdr_count || !out_summary ||
        !out_shdr_count || !out_sec_summary) {
        return ELFO_ERR_INVALID_ARG;
    }

    *out_shdr_count = 0u;
    memset(out_sec_summary, 0, sizeof(*out_sec_summary));

    ElfoStatus base_st = elfo_inspect_buffer(buf, out_hdr, out_phdrs, phdr_capacity,
                                             out_phdr_count, out_summary, findings);
    if (base_st != ELFO_OK &&
        (buf->size < ELFO_EHDR64_SIZE ||
         out_hdr->ei_magic[0] != 0x7Fu ||
         out_hdr->ei_class != ELFO_ELFCLASS64 ||
         out_hdr->ei_data != ELFO_ELFDATA2LSB)) {
        return base_st;
    }

    uint32_t eff_shstrndx = out_hdr->e_shstrndx;
    bool ext_shnum = false, ext_shstr = false;
    ElfoStatus sp_st = elfo_parse_section_headers(buf, out_hdr, out_shdrs, shdr_capacity,
                                                  out_shdr_count, &eff_shstrndx,
                                                  &ext_shnum, &ext_shstr, findings);
    if (sp_st != ELFO_OK) {
        return (base_st != ELFO_OK) ? base_st : sp_st;
    }

    ElfoStatus sv_st = elfo_validate_section_headers(buf, out_hdr, out_shdrs, *out_shdr_count,
                                                     eff_shstrndx, ext_shnum, ext_shstr,
                                                     out_sec_summary, findings);
    if (base_st != ELFO_OK) {
        return base_st;
    }
    return sv_st;
}
