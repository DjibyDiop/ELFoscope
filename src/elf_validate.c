#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static bool is_power_of_two_u64(uint64_t v) {
    return (v != 0ULL) && ((v & (v - 1ULL)) == 0ULL);
}

static bool ranges_overlap_u64(uint64_t a0, uint64_t a1, uint64_t b0, uint64_t b1) {
    return (a0 < b1) && (b0 < a1);
}

ElfoStatus elfo_validate_program_headers(const ElfoBuffer *buf,
                                         const ElfoHeader *hdr,
                                         const ElfoPhdr *phdrs,
                                         size_t phdr_count,
                                         ElfoProgramSummary *out_summary,
                                         ElfoFindingList *findings) {
    if (!buf || !hdr || (!phdrs && phdr_count > 0u) || !out_summary) {
        return ELFO_ERR_INVALID_ARG;
    }

    memset(out_summary, 0, sizeof(*out_summary));
    ElfoStatus first_error = ELFO_OK;

    for (size_t i = 0u; i < phdr_count; i++) {
        const ElfoPhdr *p = &phdrs[i];
        uint64_t file_end = 0ULL;
        uint64_t va_end = 0ULL;
        uint64_t pa_end = 0ULL;

        if (!elfo_checked_add_u64(p->p_offset, p->p_filesz, &file_end)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Segment #%u (%s): p_offset + p_filesz overflows uint64",
                     p->index, elfo_ptype_str(p->p_type));
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                              (int32_t)p->index, p->p_offset, "ELFO-SEG-OVERFLOW", msg);
            if (first_error == ELFO_OK) {
                first_error = ELFO_ERR_OVERFLOW;
            }
        } else if (p->p_filesz > 0ULL && file_end > (uint64_t)buf->size) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Segment #%u (%s): file range [0x%llx..0x%llx) exceeds file size (%zu bytes)",
                     p->index, elfo_ptype_str(p->p_type),
                     (unsigned long long)p->p_offset,
                     (unsigned long long)file_end, buf->size);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS,
                              (int32_t)p->index, p->p_offset, "ELFO-SEG-OOB", msg);
            if (first_error == ELFO_OK) {
                first_error = ELFO_ERR_OUT_OF_BOUNDS;
            }
        }

        bool va_valid = elfo_checked_add_u64(p->p_vaddr, p->p_memsz, &va_end);
        if (!va_valid) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Segment #%u (%s): p_vaddr + p_memsz overflows uint64",
                     p->index, elfo_ptype_str(p->p_type));
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW,
                              (int32_t)p->index, p->p_vaddr, "ELFO-SEG-VA-OVERFLOW", msg);
            if (first_error == ELFO_OK) {
                first_error = ELFO_ERR_OVERFLOW;
            }
        }

        if (!elfo_checked_add_u64(p->p_paddr, p->p_memsz, &pa_end)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Segment #%u (%s): p_paddr + p_memsz overflows uint64",
                     p->index, elfo_ptype_str(p->p_type));
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK,
                              (int32_t)p->index, p->p_paddr, "ELFO-SEG-PA-OVERFLOW", msg);
        }

        if (p->p_align > 1ULL && !is_power_of_two_u64(p->p_align)) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Segment #%u (%s): non-power-of-two alignment 0x%llx",
                     p->index, elfo_ptype_str(p->p_type),
                     (unsigned long long)p->p_align);
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR,
                              (int32_t)p->index, p->p_offset, "ELFO-SEG-BAD-ALIGN", msg);
            if (first_error == ELFO_OK) {
                first_error = ELFO_ERR_BAD_PHDR;
            }
        }

        if (p->p_type == ELFO_PT_INTERP) {
            out_summary->has_interp = true;
        } else if (p->p_type == ELFO_PT_DYNAMIC) {
            out_summary->has_dynamic = true;
        } else if (p->p_type == ELFO_PT_GNU_RELRO) {
            out_summary->has_gnu_relro = true;
        } else if (p->p_type == ELFO_PT_GNU_STACK) {
            out_summary->has_gnu_stack = true;
            if ((p->p_flags & ELFO_PF_X) != 0u) {
                out_summary->gnu_stack_exec = true;
                elfo_finding_push(findings, ELFO_SEV_SECURITY, ELFO_OK,
                                  (int32_t)p->index, p->p_offset, "ELFO-STACK-EXEC",
                                  "PT_GNU_STACK has PF_X set (executable stack enabled)");
            }
        } else if (p->p_type == ELFO_PT_LOAD) {
            out_summary->load_count++;

            if (p->p_filesz > p->p_memsz) {
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u: p_filesz (0x%llx) exceeds p_memsz (0x%llx)",
                         p->index,
                         (unsigned long long)p->p_filesz,
                         (unsigned long long)p->p_memsz);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR,
                                  (int32_t)p->index, p->p_offset, "ELFO-SEG-FILESZ-GT-MEMSZ", msg);
                if (first_error == ELFO_OK) {
                    first_error = ELFO_ERR_BAD_PHDR;
                }
            }

            if (p->p_align > 1ULL && is_power_of_two_u64(p->p_align)) {
                if ((p->p_vaddr % p->p_align) != (p->p_offset % p->p_align)) {
                    char msg[160];
                    snprintf(msg, sizeof(msg),
                             "PT_LOAD #%u: p_vaddr (0x%llx) != p_offset (0x%llx) mod 0x%llx",
                             p->index,
                             (unsigned long long)p->p_vaddr,
                             (unsigned long long)p->p_offset,
                             (unsigned long long)p->p_align);
                    elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR,
                                      (int32_t)p->index, p->p_offset, "ELFO-SEG-CONGRUENCE", msg);
                    if (first_error == ELFO_OK) {
                        first_error = ELFO_ERR_BAD_PHDR;
                    }
                }
            }

            if ((p->p_flags & ELFO_PF_X) != 0u) {
                out_summary->exec_count++;
                if (va_valid && hdr->e_entry >= p->p_vaddr && hdr->e_entry < va_end) {
                    out_summary->entry_in_exec_load = true;
                }
            }

            if ((p->p_flags & (ELFO_PF_W | ELFO_PF_X)) == (ELFO_PF_W | ELFO_PF_X)) {
                out_summary->wx_count++;
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u violates W^X: writable and executable (vaddr=0x%llx)",
                         p->index, (unsigned long long)p->p_vaddr);
                elfo_finding_push(findings, ELFO_SEV_SECURITY, ELFO_OK,
                                  (int32_t)p->index, p->p_offset, "ELFO-SEG-WX", msg);
            }

            if (va_valid && p->p_memsz > 0ULL) {
                if (!out_summary->has_load_bounds) {
                    out_summary->min_vaddr = p->p_vaddr;
                    out_summary->max_vaddr = va_end;
                    out_summary->has_load_bounds = true;
                } else {
                    if (p->p_vaddr < out_summary->min_vaddr) {
                        out_summary->min_vaddr = p->p_vaddr;
                    }
                    if (va_end > out_summary->max_vaddr) {
                        out_summary->max_vaddr = va_end;
                    }
                }
            }
        }
    }

    /* Pairwise PT_LOAD overlap check */
    for (size_t i = 0u; i < phdr_count; i++) {
        if (phdrs[i].p_type != ELFO_PT_LOAD) {
            continue;
        }
        uint64_t a_va_end = 0ULL;
        uint64_t a_file_end = 0ULL;
        bool a_va_ok = (phdrs[i].p_memsz > 0ULL) &&
                       elfo_checked_add_u64(phdrs[i].p_vaddr, phdrs[i].p_memsz, &a_va_end);
        bool a_file_ok = (phdrs[i].p_filesz > 0ULL) &&
                         elfo_checked_add_u64(phdrs[i].p_offset, phdrs[i].p_filesz, &a_file_end);

        for (size_t j = i + 1u; j < phdr_count; j++) {
            if (phdrs[j].p_type != ELFO_PT_LOAD) {
                continue;
            }
            uint64_t b_va_end = 0ULL;
            uint64_t b_file_end = 0ULL;
            bool b_va_ok = (phdrs[j].p_memsz > 0ULL) &&
                           elfo_checked_add_u64(phdrs[j].p_vaddr, phdrs[j].p_memsz, &b_va_end);
            bool b_file_ok = (phdrs[j].p_filesz > 0ULL) &&
                             elfo_checked_add_u64(phdrs[j].p_offset, phdrs[j].p_filesz, &b_file_end);

            if (a_va_ok && b_va_ok &&
                ranges_overlap_u64(phdrs[i].p_vaddr, a_va_end, phdrs[j].p_vaddr, b_va_end)) {
                out_summary->overlap_va_count++;
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u [0x%llx..0x%llx) overlaps PT_LOAD #%u [0x%llx..0x%llx) in virtual memory",
                         phdrs[i].index,
                         (unsigned long long)phdrs[i].p_vaddr,
                         (unsigned long long)a_va_end,
                         phdrs[j].index,
                         (unsigned long long)phdrs[j].p_vaddr,
                         (unsigned long long)b_va_end);
                elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR,
                                  (int32_t)phdrs[j].index, phdrs[j].p_vaddr,
                                  "ELFO-SEG-VA-OVERLAP", msg);
                if (first_error == ELFO_OK) {
                    first_error = ELFO_ERR_BAD_PHDR;
                }
            }

            if (a_file_ok && b_file_ok &&
                ranges_overlap_u64(phdrs[i].p_offset, a_file_end, phdrs[j].p_offset, b_file_end)) {
                out_summary->overlap_file_count++;
                char msg[160];
                snprintf(msg, sizeof(msg),
                         "PT_LOAD #%u [0x%llx..0x%llx) overlaps PT_LOAD #%u [0x%llx..0x%llx) in file bytes",
                         phdrs[i].index,
                         (unsigned long long)phdrs[i].p_offset,
                         (unsigned long long)a_file_end,
                         phdrs[j].index,
                         (unsigned long long)phdrs[j].p_offset,
                         (unsigned long long)b_file_end);
                elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK,
                                  (int32_t)phdrs[j].index, phdrs[j].p_offset,
                                  "ELFO-SEG-FILE-OVERLAP", msg);
            }
        }
    }

    if (hdr->e_type == ELFO_ET_EXEC || hdr->e_type == ELFO_ET_DYN) {
        if (out_summary->load_count == 0u) {
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, 0ULL,
                              "ELFO-NO-PT-LOAD",
                              "Executable/shared ELF defines zero PT_LOAD segments");
        } else if (hdr->e_entry != 0ULL && !out_summary->entry_in_exec_load) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Entry point 0x%llx does not fall inside any executable PT_LOAD segment",
                     (unsigned long long)hdr->e_entry);
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, hdr->e_entry,
                              "ELFO-ENTRY-NOT-EXEC", msg);
        }
    }

    return first_error;
}

ElfoStatus elfo_inspect_buffer(const ElfoBuffer *buf,
                               ElfoHeader *out_hdr,
                               ElfoPhdr *out_phdrs,
                               size_t phdr_capacity,
                               size_t *out_phdr_count,
                               ElfoProgramSummary *out_summary,
                               ElfoFindingList *findings) {
    if (!buf || !out_hdr || !out_phdr_count || !out_summary) {
        return ELFO_ERR_INVALID_ARG;
    }
    *out_phdr_count = 0u;
    memset(out_summary, 0, sizeof(*out_summary));

    ElfoStatus st = elfo_parse_header(buf, out_hdr, findings);
    if (st != ELFO_OK) {
        return st;
    }

    st = elfo_parse_program_headers(buf, out_hdr, out_phdrs, phdr_capacity,
                                    out_phdr_count, findings);
    if (st != ELFO_OK) {
        return st;
    }

    return elfo_validate_program_headers(buf, out_hdr, out_phdrs, *out_phdr_count,
                                         out_summary, findings);
}
