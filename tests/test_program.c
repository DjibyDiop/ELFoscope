#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        g_failures++; \
    } \
} while (0)

static void wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr_u64(uint8_t *p, uint64_t v) {
    for (size_t i = 0u; i < 8u; i++) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void init_elf64_header(uint8_t *buf, uint16_t e_type, uint64_t e_entry,
                              uint64_t e_phoff, uint16_t e_phentsize, uint16_t e_phnum) {
    memset(buf, 0, ELFO_EHDR64_SIZE);
    buf[0] = 0x7Fu;
    buf[1] = (uint8_t)'E';
    buf[2] = (uint8_t)'L';
    buf[3] = (uint8_t)'F';
    buf[4] = ELFO_ELFCLASS64;
    buf[5] = ELFO_ELFDATA2LSB;
    buf[6] = ELFO_EV_CURRENT;
    wr_u16(buf + 16u, e_type);
    wr_u16(buf + 18u, ELFO_EM_X86_64);
    wr_u32(buf + 20u, ELFO_EV_CURRENT);
    wr_u64(buf + 24u, e_entry);
    wr_u64(buf + 32u, e_phoff);
    wr_u16(buf + 52u, ELFO_EHDR64_SIZE);
    wr_u16(buf + 54u, e_phentsize);
    wr_u16(buf + 56u, e_phnum);
    wr_u16(buf + 58u, ELFO_SHDR64_SIZE);
}

static void write_phdr(uint8_t *p, uint32_t type, uint32_t flags,
                       uint64_t off, uint64_t va, uint64_t filesz, uint64_t memsz, uint64_t align) {
    wr_u32(p + 0u, type);
    wr_u32(p + 4u, flags);
    wr_u64(p + 8u, off);
    wr_u64(p + 16u, va);
    wr_u64(p + 24u, va);
    wr_u64(p + 32u, filesz);
    wr_u64(p + 40u, memsz);
    wr_u64(p + 48u, align);
}

int main(void) {
    uint8_t img[512];
    ElfoBuffer buf;
    ElfoHeader hdr;
    ElfoPhdr phdrs[16];
    ElfoFinding fstore[32];
    ElfoFindingList flist;
    size_t ph_count = 0u;

    /* 1. Valid ELF64 with 2 PT_LOAD segments */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401100ULL, 64ULL, 56u, 2u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x40ULL, 0x40ULL, 0x1000ULL);
    write_phdr(img + 64u + 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W,
               0x180ULL, 0x402180ULL, 0x20ULL, 0x80ULL, 0x1000ULL);

    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_OK, "valid phdr test header");
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_OK,
          "valid program headers parse");
    CHECK(ph_count == 2u, "parsed 2 phdrs");
    CHECK(phdrs[0].p_type == ELFO_PT_LOAD && phdrs[1].p_memsz == 0x80ULL, "phdr values match");

    /* 2. e_phoff + e_phnum * e_phentsize overflow */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401000ULL, UINT64_MAX - 16ULL, 56u, 2u);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_OK, "overflow header parses");
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_ERR_OVERFLOW,
          "phdr table overflow rejected");

    /* 3. Out-of-bounds phdr table */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401000ULL, 480ULL, 56u, 2u);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    (void)elfo_parse_header(&buf, &hdr, &flist);
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_ERR_OUT_OF_BOUNDS,
          "phdr table past EOF rejected");

    /* 4. e_phoff overlapping ELF header */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401000ULL, 32ULL, 56u, 1u);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    (void)elfo_parse_header(&buf, &hdr, &flist);
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_ERR_BAD_PHDR,
          "phoff < 64 rejected");

    /* 5. Oversized e_phnum (> ELFO_MAX_SANE_PHNUM) */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401000ULL, 64ULL, 56u, 5000u);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    (void)elfo_parse_header(&buf, &hdr, &flist);
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_ERR_BAD_PHDR,
          "oversized phnum rejected");

    /* 6. Invalid e_phentsize */
    memset(img, 0, sizeof(img));
    init_elf64_header(img, ELFO_ET_EXEC, 0x401000ULL, 64ULL, 40u, 1u);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    (void)elfo_parse_header(&buf, &hdr, &flist);
    CHECK(elfo_parse_program_headers(&buf, &hdr, phdrs, 16u, &ph_count, &flist) == ELFO_ERR_BAD_PHDR,
          "invalid phentsize rejected");

    if (g_failures != 0) {
        fprintf(stderr, "test_program: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_program: ALL PASS\n");
    return 0;
}
