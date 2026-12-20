#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
    } \
} while (0)

static void w16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static void w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void w64(uint8_t *p, uint64_t v) {
    w32(p, (uint32_t)(v & 0xffffffffULL));
    w32(p + 4, (uint32_t)(v >> 32));
}

static void write_ehdr(uint8_t *b, uint16_t type, uint64_t shoff, uint16_t shentsize,
                       uint16_t shnum, uint16_t shstrndx) {
    memset(b, 0, ELFO_EHDR64_SIZE);
    b[0] = 0x7fu; b[1] = 'E'; b[2] = 'L'; b[3] = 'F';
    b[4] = ELFO_ELFCLASS64;
    b[5] = ELFO_ELFDATA2LSB;
    b[6] = ELFO_EV_CURRENT;
    w16(b + 16, type);
    w16(b + 18, ELFO_EM_X86_64);
    w32(b + 20, ELFO_EV_CURRENT);
    w16(b + 52, ELFO_EHDR64_SIZE);
    w16(b + 54, ELFO_PHDR64_SIZE);
    w16(b + 58, shentsize);
    w16(b + 60, shnum);
    w16(b + 62, shstrndx);
    w64(b + 40, shoff);
}

static void write_shdr(uint8_t *s, uint32_t name, uint32_t type, uint64_t flags,
                       uint64_t addr, uint64_t off, uint64_t sz,
                       uint32_t link, uint32_t info, uint64_t align, uint64_t entsize) {
    w32(s + 0, name);
    w32(s + 4, type);
    w64(s + 8, flags);
    w64(s + 16, addr);
    w64(s + 24, off);
    w64(s + 32, sz);
    w32(s + 40, link);
    w32(s + 44, info);
    w64(s + 48, align);
    w64(s + 56, entsize);
}

static bool has_finding_code(const ElfoFindingList *fl, const char *code) {
    for (size_t i = 0u; i < fl->count; i++) {
        if (strcmp(fl->items[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

static size_t build_valid_rel_fixture(uint8_t *buf, size_t cap) {
    static const char shstrs[] = "\0.text\0.rodata\0.data\0.bss\0.symtab\0.strtab\0.rela.text\0.shstrtab\0";
    const uint64_t text_off = 0x40ULL;
    const uint64_t ro_off   = 0x60ULL;
    const uint64_t data_off = 0x70ULL;
    const uint64_t sym_off  = 0x80ULL;
    const uint64_t str_off  = 0xb0ULL;
    const uint64_t rela_off = 0xc0ULL;
    const uint64_t shst_off = 0xd8ULL;
    const uint64_t shdr_off = 0x120ULL;
    const size_t total      = (size_t)(shdr_off + 9u * ELFO_SHDR64_SIZE);
    if (cap < total) return 0u;
    memset(buf, 0, total);

    write_ehdr(buf, ELFO_ET_REL, shdr_off, ELFO_SHDR64_SIZE, 9u, 8u);
    buf[text_off] = 0xc3u; /* ret */
    memcpy(buf + ro_off, "hi", 3u);
    w64(buf + data_off, 42ULL);
    memcpy(buf + str_off, "\0fn\0", 4u);
    memcpy(buf + shst_off, shstrs, sizeof(shstrs));

    uint8_t *sh = buf + shdr_off;
    write_shdr(sh + 0 * 64, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
    write_shdr(sh + 1 * 64, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
               0x401000ULL, text_off, 16ULL, 0u, 0u, 16ULL, 0ULL);
    write_shdr(sh + 2 * 64, 7u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC,
               0x402000ULL, ro_off, 8ULL, 0u, 0u, 8ULL, 0ULL);
    write_shdr(sh + 3 * 64, 15u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
               0x403000ULL, data_off, 8ULL, 0u, 0u, 8ULL, 0ULL);
    /* NOBITS larger than file size is completely valid! */
    write_shdr(sh + 4 * 64, 21u, ELFO_SHT_NOBITS, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
               0x404000ULL, 0x999999ULL, 0x100000ULL, 0u, 0u, 16ULL, 0ULL);
    write_shdr(sh + 5 * 64, 26u, ELFO_SHT_SYMTAB, 0ULL,
               0ULL, sym_off, 48ULL, 6u, 1u, 8ULL, 24ULL);
    write_shdr(sh + 6 * 64, 34u, ELFO_SHT_STRTAB, 0ULL,
               0ULL, str_off, 4ULL, 0u, 0u, 1ULL, 0ULL);
    write_shdr(sh + 7 * 64, 42u, ELFO_SHT_RELA, ELFO_SHF_INFO_LINK,
               0ULL, rela_off, 24ULL, 5u, 1u, 8ULL, 24ULL);
    write_shdr(sh + 8 * 64, 53u, ELFO_SHT_STRTAB, 0ULL,
               0ULL, shst_off, sizeof(shstrs) - 1u, 0u, 0u, 1ULL, 0ULL);
    return total;
}

int main(void) {
    static uint8_t img[4096];

    /* 1. Valid multi-section ET_REL with PROGBITS/NOBITS/SYMTAB/STRTAB/RELA */
    {
        size_t sz = build_valid_rel_fixture(img, sizeof(img));
        CHECK(sz > 0u, "fixture built");
        ElfoBuffer buf;
        elfo_buf_init(&buf, img, sz);

        ElfoHeader hdr;
        ElfoPhdr phdrs[8];
        ElfoShdr shdrs[32];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoFinding fst[64];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 64u);
        size_t phn = 0u, shn = 0u;

        ElfoStatus st = elfo_inspect_full(&buf, &hdr, phdrs, 8u, &phn, &psum,
                                          shdrs, 32u, &shn, &ssum, &fl);
        CHECK(st == ELFO_OK && fl.error_count == 0u && fl.security_count == 0u,
              "valid multi-section ELF64 passes cleanly");
        CHECK(shn == 9u && ssum.has_text && ssum.has_data && ssum.has_rodata &&
              ssum.has_bss && ssum.has_symtab && ssum.has_shstrtab &&
              ssum.progbits_count == 3u && ssum.nobits_count == 1u &&
              ssum.rela_count == 1u && ssum.strtab_count == 2u,
              "summary counts & named section flags accurate");
        CHECK(strcmp(shdrs[1].name, ".text") == 0 && strcmp(shdrs[4].name, ".bss") == 0 &&
              strcmp(shdrs[7].name, ".rela.text") == 0,
              "resolved .shstrtab section names");
    }

    /* 2. Extended section numbering (SHN_XINDEX: e_shnum=0, e_shstrndx=0xFFFF) */
    {
        memset(img, 0, 1024u);
        const char shstrs[] = "\0.text\0.shstrtab\0";
        const uint64_t sh_off = 0x80ULL;
        const size_t total = (size_t)(sh_off + 3u * ELFO_SHDR64_SIZE);
        write_ehdr(img, ELFO_ET_REL, sh_off, ELFO_SHDR64_SIZE, 0u, ELFO_SHN_XINDEX);
        img[0x40] = 0xc3u;
        memcpy(img + 0x50, shstrs, sizeof(shstrs));
        uint8_t *sh = img + sh_off;
        /* SHDR #0 holds sh_size=3 (true shnum) and sh_link=2 (true shstrndx) */
        write_shdr(sh + 0 * 64, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 3ULL, 2u, 0u, 0ULL, 0ULL);
        write_shdr(sh + 1 * 64, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
                   0x401000ULL, 0x40ULL, 8ULL, 0u, 0u, 8ULL, 0ULL);
        write_shdr(sh + 2 * 64, 7u, ELFO_SHT_STRTAB, 0ULL,
                   0ULL, 0x50ULL, sizeof(shstrs) - 1u, 0u, 0u, 1ULL, 0ULL);

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, total);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoFinding fst[32];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 32u);
        size_t phn = 0u, shn = 0u;
        ElfoStatus st = elfo_inspect_full(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                          shdrs, 16u, &shn, &ssum, &fl);
        CHECK(st == ELFO_OK && shn == 3u && ssum.extended_shnum && ssum.extended_shstrndx &&
              ssum.effective_shstrndx == 2u && strcmp(shdrs[1].name, ".text") == 0,
              "SHN_XINDEX extended shnum & shstrndx decoded accurately");
    }

    /* 3. Negative checks: W+X section, overflow, OOB, bad align, bad link/entsize, overlaps */
    {
        size_t sz = build_valid_rel_fixture(img, sizeof(img));
        uint8_t *sh = img + 0x120ULL;
        /* Section #1 W+X + bad align */
        w64(sh + 1 * 64 + 8, ELFO_SHF_ALLOC | ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR);
        w64(sh + 1 * 64 + 48, 3ULL);
        /* Section #2 file overlap with section #1 (text_off=0x40..0x50) + VA overlap */
        w64(sh + 2 * 64 + 24, 0x48ULL);
        w64(sh + 2 * 64 + 16, 0x401008ULL);
        /* Section #5 SYMTAB bad entsize=8 & bad sh_link=99 */
        w64(sh + 5 * 64 + 56, 8ULL);
        w32(sh + 5 * 64 + 40, 99u);
        /* Section #3 OOB offset */
        w64(sh + 3 * 64 + 24, sz + 16ULL);

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, sz);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoFinding fst[64];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 64u);
        size_t phn = 0u, shn = 0u;
        ElfoStatus st = elfo_inspect_full(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                          shdrs, 16u, &shn, &ssum, &fl);
        CHECK(st != ELFO_OK && ssum.alloc_wx_count == 1u &&
              ssum.file_overlap_count >= 1u && ssum.va_overlap_count >= 1u,
              "section security & structural violations detected");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-WX"), "ELFO-SHDR-WX emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-BAD-ALIGN"), "ELFO-SHDR-BAD-ALIGN emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-FILE-OVERLAP"), "ELFO-SHDR-FILE-OVERLAP emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-VA-OVERLAP"), "ELFO-SHDR-VA-OVERLAP emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-ENTSIZE"), "ELFO-SHDR-ENTSIZE emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-BAD-LINK"), "ELFO-SHDR-BAD-LINK emitted");
        CHECK(has_finding_code(&fl, "ELFO-SHDR-OOB"), "ELFO-SHDR-OOB emitted");
    }

    /* 4. Section uint64 overflow + unterminated strtab + bad shstrndx */
    {
        size_t sz = build_valid_rel_fixture(img, sizeof(img));
        uint8_t *sh = img + 0x120ULL;
        w64(sh + 1 * 64 + 24, UINT64_MAX - 4ULL); /* sh_offset + sh_size overflows */
        img[0xb0ULL + 3u] = 'Z'; /* remove NUL terminator of .strtab */

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, sz);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoFinding fst[64];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 64u);
        size_t phn = 0u, shn = 0u;
        ElfoStatus st = elfo_inspect_full(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                          shdrs, 16u, &shn, &ssum, &fl);
        CHECK(st == ELFO_ERR_OVERFLOW && has_finding_code(&fl, "ELFO-SHDR-OVERFLOW") &&
              has_finding_code(&fl, "ELFO-SHDR-STRTAB-UNTERM"),
              "uint64 section overflow and unterminated strtab detected");
    }

    /* 5. Oversized / overlapping header shnum checks */
    {
        write_ehdr(img, ELFO_ET_EXEC, 32ULL, ELFO_SHDR64_SIZE, 2u, 0u);
        ElfoBuffer buf;
        elfo_buf_init(&buf, img, 256u);
        ElfoHeader hdr;
        ElfoShdr shdrs[8];
        ElfoFinding fst[16];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 16u);
        size_t shn = 0u;
        ElfoStatus hst = elfo_parse_header(&buf, &hdr, &fl);
        ElfoStatus st = elfo_parse_section_headers(&buf, &hdr, shdrs, 8u, &shn,
                                                   NULL, NULL, NULL, &fl);
        CHECK(hst == ELFO_OK && st == ELFO_ERR_BAD_SHDR &&
              has_finding_code(&fl, "ELFO-SHDR-OVERLAP-HDR"),
              "rejects e_shoff overlapping ELF64 header");
    }

    if (g_fail > 0) {
        printf("test_section: %d PASSED, %d FAIL\n", g_pass, g_fail);
        return 1;
    }
    printf("test_section: ALL PASS (%d checks)\n", g_pass);
    return 0;
}
