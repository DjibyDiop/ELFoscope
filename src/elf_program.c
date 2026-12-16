#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

ElfoStatus elfo_parse_program_headers(const ElfoBuffer *buf,
                                      const ElfoHeader *hdr,
                                      ElfoPhdr *out_phdrs,
                                      size_t phdr_capacity,
                                      size_t *out_count,
                                      ElfoFindingList *findings) {
    if (!buf || !hdr || !out_count || (!out_phdrs && phdr_capacity > 0u)) {
        return ELFO_ERR_INVALID_ARG;
    }
    *out_count = 0u;

    if (hdr->e_phnum == 0u) {
        return ELFO_OK;
    }

    if (hdr->e_phnum == ELFO_PN_XNUM) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR, -1, 56ULL,
                          "ELFO-PHDR-PN-XNUM",
                          "Extended program header count PN_XNUM (0xFFFF) is not supported in v0.1");
        return ELFO_ERR_BAD_PHDR;
    }

    if (hdr->e_phnum > ELFO_MAX_SANE_PHNUM) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Oversized program header table: e_phnum=%u exceeds safety ceiling (%u)",
                 hdr->e_phnum, ELFO_MAX_SANE_PHNUM);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR, -1, 56ULL,
                          "ELFO-PHDR-OVERSIZED", msg);
        return ELFO_ERR_BAD_PHDR;
    }

    if (hdr->e_phentsize != ELFO_PHDR64_SIZE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Invalid e_phentsize=%u (expected %u for ELF64)",
                 hdr->e_phentsize, ELFO_PHDR64_SIZE);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR, -1, 54ULL,
                          "ELFO-PHDR-ENTSIZE", msg);
        return ELFO_ERR_BAD_PHDR;
    }

    if (hdr->e_phoff < hdr->e_ehsize) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Program header offset 0x%llx overlaps ELF header [0..0x%x)",
                 (unsigned long long)hdr->e_phoff, hdr->e_ehsize);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_PHDR, -1, hdr->e_phoff,
                          "ELFO-PHDR-OVERLAP-HDR", msg);
        return ELFO_ERR_BAD_PHDR;
    }

    uint64_t table_bytes = 0ULL;
    uint64_t table_end = 0ULL;
    if (!elfo_checked_mul_u64((uint64_t)hdr->e_phnum, (uint64_t)hdr->e_phentsize, &table_bytes) ||
        !elfo_checked_add_u64(hdr->e_phoff, table_bytes, &table_end)) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OVERFLOW, -1, 32ULL,
                          "ELFO-PHDR-OVERFLOW",
                          "Program header table offset/size overflows 64-bit arithmetic");
        return ELFO_ERR_OVERFLOW;
    }

    if (table_end > (uint64_t)buf->size) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Program header table [0x%llx..0x%llx) exceeds file size (%zu bytes)",
                 (unsigned long long)hdr->e_phoff,
                 (unsigned long long)table_end,
                 buf->size);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_OUT_OF_BOUNDS, -1, hdr->e_phoff,
                          "ELFO-PHDR-OOB", msg);
        return ELFO_ERR_OUT_OF_BOUNDS;
    }

    if ((size_t)hdr->e_phnum > phdr_capacity) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Caller Phdr buffer capacity (%zu) is smaller than e_phnum (%u)",
                 phdr_capacity, hdr->e_phnum);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_CAPACITY, -1, 56ULL,
                          "ELFO-PHDR-CAPACITY", msg);
        return ELFO_ERR_CAPACITY;
    }

    for (uint16_t i = 0u; i < hdr->e_phnum; i++) {
        uint64_t off = hdr->e_phoff + (uint64_t)i * (uint64_t)hdr->e_phentsize;
        ElfoPhdr *p = &out_phdrs[i];
        memset(p, 0, sizeof(*p));
        p->index = i;

        if (!elfo_read_u32_le(buf, off + 0ULL, &p->p_type) ||
            !elfo_read_u32_le(buf, off + 4ULL, &p->p_flags) ||
            !elfo_read_u64_le(buf, off + 8ULL, &p->p_offset) ||
            !elfo_read_u64_le(buf, off + 16ULL, &p->p_vaddr) ||
            !elfo_read_u64_le(buf, off + 24ULL, &p->p_paddr) ||
            !elfo_read_u64_le(buf, off + 32ULL, &p->p_filesz) ||
            !elfo_read_u64_le(buf, off + 40ULL, &p->p_memsz) ||
            !elfo_read_u64_le(buf, off + 48ULL, &p->p_align)) {
            elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED, (int32_t)i, off,
                              "ELFO-PHDR-TRUNCATED", "Truncated program header entry");
            return ELFO_ERR_TRUNCATED;
        }
    }

    *out_count = (size_t)hdr->e_phnum;
    return ELFO_OK;
}
