#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

ElfoStatus elfo_parse_header(const ElfoBuffer *buf,
                             ElfoHeader *out_hdr,
                             ElfoFindingList *findings) {
    if (!buf || !out_hdr) {
        return ELFO_ERR_INVALID_ARG;
    }
    memset(out_hdr, 0, sizeof(*out_hdr));

    if (buf->size < 4u) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED, -1, 0ULL,
                          "ELFO-HDR-TRUNCATED",
                          "File is smaller than 4-byte ELF magic prefix");
        return ELFO_ERR_TRUNCATED;
    }

    for (size_t i = 0u; i < 4u; i++) {
        (void)elfo_read_u8(buf, (uint64_t)i, &out_hdr->ei_magic[i]);
    }
    if (out_hdr->ei_magic[0] != 0x7Fu || out_hdr->ei_magic[1] != (uint8_t)'E' ||
        out_hdr->ei_magic[2] != (uint8_t)'L' || out_hdr->ei_magic[3] != (uint8_t)'F') {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Invalid ELF magic: %02x %02x %02x %02x (expected 7f 45 4c 46)",
                 out_hdr->ei_magic[0], out_hdr->ei_magic[1],
                 out_hdr->ei_magic[2], out_hdr->ei_magic[3]);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_MAGIC, -1, 0ULL,
                          "ELFO-HDR-MAGIC", msg);
        return ELFO_ERR_BAD_MAGIC;
    }

    if (buf->size < ELFO_EHDR64_SIZE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Truncated ELF header: %zu bytes available, %u bytes required for ELF64",
                 buf->size, ELFO_EHDR64_SIZE);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED, -1, (uint64_t)buf->size,
                          "ELFO-HDR-TRUNCATED", msg);
        return ELFO_ERR_TRUNCATED;
    }

    (void)elfo_read_u8(buf, 4ULL, &out_hdr->ei_class);
    (void)elfo_read_u8(buf, 5ULL, &out_hdr->ei_data);
    (void)elfo_read_u8(buf, 6ULL, &out_hdr->ei_version);
    (void)elfo_read_u8(buf, 7ULL, &out_hdr->ei_osabi);
    (void)elfo_read_u8(buf, 8ULL, &out_hdr->ei_abiversion);

    if (out_hdr->ei_class != ELFO_ELFCLASS64) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Unsupported EI_CLASS=%u (%s); ELFoscope v0.1 supports ELF64 (2) only",
                 out_hdr->ei_class, elfo_class_str(out_hdr->ei_class));
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_UNSUPPORTED_CLASS, -1, 4ULL,
                          "ELFO-HDR-CLASS", msg);
        return ELFO_ERR_UNSUPPORTED_CLASS;
    }

    if (out_hdr->ei_data != ELFO_ELFDATA2LSB) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Unsupported EI_DATA=%u (%s); ELFoscope v0.1 supports little-endian (1) only",
                 out_hdr->ei_data, elfo_data_str(out_hdr->ei_data));
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_UNSUPPORTED_ENDIAN, -1, 5ULL,
                          "ELFO-HDR-ENDIAN", msg);
        return ELFO_ERR_UNSUPPORTED_ENDIAN;
    }

    if (out_hdr->ei_version != ELFO_EV_CURRENT) {
        char msg[160];
        snprintf(msg, sizeof(msg), "Invalid EI_VERSION=%u (expected 1)", out_hdr->ei_version);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_VERSION, -1, 6ULL,
                          "ELFO-HDR-VERSION", msg);
        return ELFO_ERR_BAD_VERSION;
    }

    if (!elfo_read_u16_le(buf, 16ULL, &out_hdr->e_type) ||
        !elfo_read_u16_le(buf, 18ULL, &out_hdr->e_machine) ||
        !elfo_read_u32_le(buf, 20ULL, &out_hdr->e_version) ||
        !elfo_read_u64_le(buf, 24ULL, &out_hdr->e_entry) ||
        !elfo_read_u64_le(buf, 32ULL, &out_hdr->e_phoff) ||
        !elfo_read_u64_le(buf, 40ULL, &out_hdr->e_shoff) ||
        !elfo_read_u32_le(buf, 48ULL, &out_hdr->e_flags) ||
        !elfo_read_u16_le(buf, 52ULL, &out_hdr->e_ehsize) ||
        !elfo_read_u16_le(buf, 54ULL, &out_hdr->e_phentsize) ||
        !elfo_read_u16_le(buf, 56ULL, &out_hdr->e_phnum) ||
        !elfo_read_u16_le(buf, 58ULL, &out_hdr->e_shentsize) ||
        !elfo_read_u16_le(buf, 60ULL, &out_hdr->e_shnum) ||
        !elfo_read_u16_le(buf, 62ULL, &out_hdr->e_shstrndx)) {
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_TRUNCATED, -1, 16ULL,
                          "ELFO-HDR-TRUNCATED", "Failed decoding ELF64 header fields");
        return ELFO_ERR_TRUNCATED;
    }

    if (out_hdr->e_version != ELFO_EV_CURRENT) {
        char msg[160];
        snprintf(msg, sizeof(msg), "Invalid e_version=%u (expected 1)", out_hdr->e_version);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_VERSION, -1, 20ULL,
                          "ELFO-HDR-VERSION", msg);
        return ELFO_ERR_BAD_VERSION;
    }

    if (out_hdr->e_machine != ELFO_EM_X86_64) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Unsupported e_machine=%u (%s); ELFoscope v0.1 supports x86-64 (62) only",
                 out_hdr->e_machine, elfo_machine_str(out_hdr->e_machine));
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_UNSUPPORTED_MACHINE, -1, 18ULL,
                          "ELFO-HDR-MACHINE", msg);
        return ELFO_ERR_UNSUPPORTED_MACHINE;
    }

    if (out_hdr->e_ehsize != ELFO_EHDR64_SIZE) {
        char msg[160];
        snprintf(msg, sizeof(msg),
                 "Unexpected e_ehsize=%u (expected %u for ELF64)",
                 out_hdr->e_ehsize, ELFO_EHDR64_SIZE);
        elfo_finding_push(findings, ELFO_SEV_ERROR, ELFO_ERR_BAD_HEADER, -1, 52ULL,
                          "ELFO-HDR-EHSIZE", msg);
        return ELFO_ERR_BAD_HEADER;
    }

    if (out_hdr->e_phnum == 0u && out_hdr->e_phoff != 0ULL) {
        elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, 32ULL,
                          "ELFO-HDR-PHOFF-ZERO-NUM",
                          "e_phoff is non-zero while e_phnum is 0");
    }

    /* Header-level section table boundary sanity check (full section parsing is v0.2) */
    if (out_hdr->e_shnum > 0u) {
        uint64_t sh_bytes = 0ULL;
        uint64_t sh_end = 0ULL;
        if (out_hdr->e_shentsize < ELFO_SHDR64_SIZE) {
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, 58ULL,
                              "ELFO-SHDR-HDR-ENTSIZE",
                              "Declared e_shentsize is smaller than 64 bytes");
        } else if (!elfo_checked_mul_u64((uint64_t)out_hdr->e_shnum,
                                         (uint64_t)out_hdr->e_shentsize, &sh_bytes) ||
                   !elfo_checked_add_u64(out_hdr->e_shoff, sh_bytes, &sh_end)) {
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, 40ULL,
                              "ELFO-SHDR-HDR-OVERFLOW",
                              "Declared section header table range overflows 64-bit integer");
        } else if (sh_end > (uint64_t)buf->size) {
            char msg[160];
            snprintf(msg, sizeof(msg),
                     "Declared section header table [0x%llx..0x%llx) exceeds file size (%zu bytes)",
                     (unsigned long long)out_hdr->e_shoff,
                     (unsigned long long)sh_end,
                     buf->size);
            elfo_finding_push(findings, ELFO_SEV_WARN, ELFO_OK, -1, 40ULL,
                              "ELFO-SHDR-HDR-BOUNDS", msg);
        }
    }

    return ELFO_OK;
}
