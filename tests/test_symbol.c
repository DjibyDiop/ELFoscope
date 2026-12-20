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

static void wr_ehdr(uint8_t *b, uint16_t type, uint64_t shoff, uint16_t shnum, uint16_t shstrndx) {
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
    w16(b + 58, ELFO_SHDR64_SIZE);
    w16(b + 60, shnum);
    w16(b + 62, shstrndx);
    w64(b + 40, shoff);
}

static void wr_shdr(uint8_t *s, uint32_t name, uint32_t type, uint64_t flags,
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

static void wr_sym(uint8_t *s, uint32_t name, uint8_t bind, uint8_t type,
                   uint8_t vis, uint16_t shndx, uint64_t val, uint64_t sz) {
    w32(s + 0, name);
    s[4] = (uint8_t)((bind << 4) | (type & 0x0fu));
    s[5] = (uint8_t)(vis & 0x03u);
    w16(s + 6, shndx);
    w64(s + 8, val);
    w64(s + 16, sz);
}

static void wr_rela(uint8_t *r, uint64_t off, uint32_t sym_idx, uint32_t rtype, int64_t addend) {
    uint64_t info = ((uint64_t)sym_idx << 32) | (uint64_t)rtype;
    uint64_t uadd = 0ULL;
    memcpy(&uadd, &addend, sizeof(uadd));
    w64(r + 0, off);
    w64(r + 8, info);
    w64(r + 16, uadd);
}

static void wr_rel(uint8_t *r, uint64_t off, uint32_t sym_idx, uint32_t rtype) {
    uint64_t info = ((uint64_t)sym_idx << 32) | (uint64_t)rtype;
    w64(r + 0, off);
    w64(r + 8, info);
}

static bool has_code(const ElfoFindingList *fl, const char *code) {
    for (size_t i = 0u; i < fl->count; i++) {
        if (strcmp(fl->items[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

/* Builds a rich valid ET_REL image:
 * Sec 0: NULL
 * Sec 1: .text (PROGBITS, 64 B)
 * Sec 2: .rodata (PROGBITS, 16 B)
 * Sec 3: .symtab (8 entries, sh_info=3, link=4)
 * Sec 4: .strtab
 * Sec 5: .rela.text (3 RELA entries: PC32, PLT32, 64)
 * Sec 6: .rel.text (1 REL entry: PC32)
 * Sec 7: .shstrtab
 */
static size_t build_rel_fixture(uint8_t *buf, size_t cap) {
    static const char shstrs[] =
        "\0.text\0.rodata\0.symtab\0.strtab\0.rela.text\0.rel.text\0.shstrtab\0";
    /* strtab offsets:
     * 0: ""
     * 1: "src.c" (len 5 -> next 7)
     * 7: "main" (len 4 -> next 12)
     * 12: "puts" (len 4 -> next 17)
     * 17: "weak_hook" (len 9 -> next 27)
     * 27: "abs_const" (len 9 -> next 37)
     * 37: "common_buf" (len 10 -> next 48)
     */
    static const char strs[] =
        "\0src.c\0main\0puts\0weak_hook\0abs_const\0common_buf\0";

    const uint64_t text_off = 0x40ULL;
    const uint64_t ro_off   = 0x80ULL;
    const uint64_t sym_off  = 0x90ULL;   /* 8 * 24 = 192 = 0xc0 -> 0x150 */
    const uint64_t str_off  = 0x150ULL;  /* 48 B -> 0x180 */
    const uint64_t rela_off = 0x180ULL;  /* 3 * 24 = 72 = 0x48 -> 0x1c8 */
    const uint64_t rel_off  = 0x1c8ULL;  /* 1 * 16 = 16 = 0x10 -> 0x1d8 */
    const uint64_t shst_off = 0x1d8ULL;  /* sizeof(shstrs)-1 = 60 -> 0x214, align to 0x220 */
    const uint64_t shdr_off = 0x220ULL;
    const size_t total = (size_t)(shdr_off + 8u * ELFO_SHDR64_SIZE);
    if (cap < total) return 0u;
    memset(buf, 0, total);

    wr_ehdr(buf, ELFO_ET_REL, shdr_off, 8u, 7u);
    buf[text_off] = 0xc3u;
    memcpy(buf + ro_off, "hello", 6u);
    memcpy(buf + str_off, strs, sizeof(strs) - 1u);
    memcpy(buf + shst_off, shstrs, sizeof(shstrs) - 1u);

    uint8_t *sym = buf + sym_off;
    wr_sym(sym + 0 * 24, 0u, 0u, 0u, 0u, 0u, 0ULL, 0ULL);                                   /* STN_UNDEF */
    wr_sym(sym + 1 * 24, 1u, ELFO_STB_LOCAL, ELFO_STT_FILE, ELFO_STV_DEFAULT, ELFO_SHN_ABS, 0ULL, 0ULL);
    wr_sym(sym + 2 * 24, 0u, ELFO_STB_LOCAL, ELFO_STT_SECTION, ELFO_STV_DEFAULT, 2u, 0ULL, 0ULL); /* .rodata */
    wr_sym(sym + 3 * 24, 7u, ELFO_STB_GLOBAL, ELFO_STT_FUNC, ELFO_STV_DEFAULT, 1u, 0ULL, 32ULL);  /* main */
    wr_sym(sym + 4 * 24, 12u, ELFO_STB_GLOBAL, ELFO_STT_NOTYPE, ELFO_STV_DEFAULT, ELFO_SHN_UNDEF, 0ULL, 0ULL); /* puts */
    wr_sym(sym + 5 * 24, 17u, ELFO_STB_WEAK, ELFO_STT_FUNC, ELFO_STV_HIDDEN, 1u, 16ULL, 8ULL);    /* weak_hook */
    wr_sym(sym + 6 * 24, 27u, ELFO_STB_GLOBAL, ELFO_STT_OBJECT, ELFO_STV_PROTECTED, ELFO_SHN_ABS, 0x1234ULL, 4ULL); /* abs_const */
    wr_sym(sym + 7 * 24, 37u, ELFO_STB_GLOBAL, ELFO_STT_COMMON, ELFO_STV_DEFAULT, ELFO_SHN_COMMON, 16ULL, 64ULL); /* common_buf */

    uint8_t *rela = buf + rela_off;
    wr_rela(rela + 0 * 24, 0x04ULL, 2u, ELFO_R_X86_64_PC32, -4);
    wr_rela(rela + 1 * 24, 0x10ULL, 4u, ELFO_R_X86_64_PLT32, -4);
    wr_rela(rela + 2 * 24, 0x20ULL, 6u, ELFO_R_X86_64_64, 8);

    wr_rel(buf + rel_off, 0x28ULL, 3u, ELFO_R_X86_64_PC32);

    uint8_t *sh = buf + shdr_off;
    wr_shdr(sh + 0 * 64, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
    wr_shdr(sh + 1 * 64, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
            0ULL, text_off, 64ULL, 0u, 0u, 16ULL, 0ULL);
    wr_shdr(sh + 2 * 64, 7u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC,
            0ULL, ro_off, 16ULL, 0u, 0u, 8ULL, 0ULL);
    wr_shdr(sh + 3 * 64, 15u, ELFO_SHT_SYMTAB, 0ULL,
            0ULL, sym_off, 8ULL * 24ULL, 4u, 3u, 8ULL, 24ULL);
    wr_shdr(sh + 4 * 64, 23u, ELFO_SHT_STRTAB, 0ULL,
            0ULL, str_off, sizeof(strs) - 1u, 0u, 0u, 1ULL, 0ULL);
    wr_shdr(sh + 5 * 64, 31u, ELFO_SHT_RELA, ELFO_SHF_INFO_LINK,
            0ULL, rela_off, 3ULL * 24ULL, 3u, 1u, 8ULL, 24ULL);
    wr_shdr(sh + 6 * 64, 42u, ELFO_SHT_REL, ELFO_SHF_INFO_LINK,
            0ULL, rel_off, 16ULL, 3u, 1u, 8ULL, 16ULL);
    wr_shdr(sh + 7 * 64, 52u, ELFO_SHT_STRTAB, 0ULL,
            0ULL, shst_off, sizeof(shstrs) - 1u, 0u, 0u, 1ULL, 0ULL);
    return total;
}

int main(void) {
    static uint8_t img[8192];

    /* 1. Valid ET_REL symbols (LOCAL/GLOBAL/WEAK/DEFINED/UNDEF/ABS/COMMON) + RELA + REL */
    {
        size_t sz = build_rel_fixture(img, sizeof(img));
        CHECK(sz > 0u, "ET_REL fixture built");

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, sz);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoSym syms[32];
        ElfoReloc relocs[32];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoSymbolSummary ysum;
        ElfoFinding fst[64];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 64u);
        size_t phn = 0u, shn = 0u, syn = 0u, ren = 0u;

        ElfoStatus st = elfo_inspect_complete(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                              shdrs, 16u, &shn, &ssum,
                                              syms, 32u, &syn, relocs, 32u, &ren,
                                              &ysum, &fl);
        CHECK(st == ELFO_OK && fl.error_count == 0u, "ET_REL complete inspection passes cleanly");
        CHECK(syn == 8u && ren == 4u, "decoded 8 symbols and 4 relocations");
        CHECK(ysum.symtab_count == 8u && ysum.dynsym_count == 0u &&
              ysum.defined_count == 6u && ysum.undef_count == 2u &&
              ysum.local_count == 3u && ysum.global_count == 4u &&
              ysum.weak_count == 1u && ysum.common_count == 1u && ysum.abs_count == 2u &&
              ysum.rela_count == 3u && ysum.rel_count == 1u &&
              ysum.unresolved_reloc_count == 0u,
              "symbol & relocation summary counts accurate");

        CHECK(strcmp(syms[3].name, "main") == 0 && syms[3].is_global && syms[3].type == ELFO_STT_FUNC &&
              syms[3].is_defined && syms[3].resolved_shndx == 1u && syms[3].st_size == 32ULL,
              "decoded GLOBAL FUNC symbol main");
        CHECK(strcmp(syms[4].name, "puts") == 0 && syms[4].is_undef && syms[4].is_global,
              "decoded UNDEF GLOBAL symbol puts");
        CHECK(strcmp(syms[5].name, "weak_hook") == 0 && syms[5].is_weak &&
              syms[5].visibility == ELFO_STV_HIDDEN,
              "decoded WEAK HIDDEN symbol");
        CHECK(syms[6].is_abs && syms[6].visibility == ELFO_STV_PROTECTED && syms[6].st_value == 0x1234ULL,
              "decoded SHN_ABS PROTECTED symbol");
        CHECK(syms[7].is_common && syms[7].type == ELFO_STT_COMMON,
              "decoded SHN_COMMON symbol");

        CHECK(relocs[0].is_rela && relocs[0].r_type == ELFO_R_X86_64_PC32 &&
              relocs[0].r_addend == -4 && strcmp(relocs[0].sym_name, ".rodata") == 0 &&
              relocs[0].sym_resolved,
              "RELA PC32 resolved section symbol .rodata with negative addend -4");
        CHECK(relocs[1].is_rela && relocs[1].r_type == ELFO_R_X86_64_PLT32 &&
              strcmp(relocs[1].sym_name, "puts") == 0 && relocs[1].r_addend == -4,
              "RELA PLT32 resolved puts");
        CHECK(relocs[2].is_rela && relocs[2].r_type == ELFO_R_X86_64_64 &&
              relocs[2].r_addend == 8 && strcmp(relocs[2].sym_name, "abs_const") == 0,
              "RELA 64 resolved abs_const");
        CHECK(!relocs[3].is_rela && relocs[3].r_addend == 0 &&
              strcmp(relocs[3].sym_name, "main") == 0,
              "REL entry decoded with addend=0 and resolved main");
        CHECK(strcmp(elfo_x86_64_reloc_str(ELFO_R_X86_64_GOTPCRELX), "R_X86_64_GOTPCRELX") == 0 &&
              strcmp(elfo_x86_64_reloc_str(ELFO_R_X86_64_REX_GOTPCRELX), "R_X86_64_REX_GOTPCRELX") == 0 &&
              strcmp(elfo_x86_64_reloc_str(ELFO_R_X86_64_IRELATIVE), "R_X86_64_IRELATIVE") == 0,
              "x86-64 relocation stringifier covers extended relocation types");
    }

    /* 2. Dynamic ET_DYN with DYNSYM + R_X86_64_RELATIVE + JUMP_SLOT + GNU_IFUNC */
    {
        static const char shstrs[] = "\0.dynsym\0.dynstr\0.rela.dyn\0.got.plt\0.shstrtab\0";
        static const char dynstr[] = "\0puts\0resolver\0";
        const uint64_t dynsym_off = 0x40ULL;  /* 3 * 24 = 72 -> 0x88 */
        const uint64_t dynstr_off = 0x88ULL;  /* 15 -> 0x97, pad 0xa0 */
        const uint64_t rela_off   = 0xa0ULL;  /* 2 * 24 = 48 -> 0xd0 */
        const uint64_t shst_off   = 0xd0ULL;  /* 46 -> 0xfe, pad 0x100 */
        const uint64_t shdr_off   = 0x100ULL;
        const size_t total = (size_t)(shdr_off + 6u * ELFO_SHDR64_SIZE);
        memset(img, 0, total);
        wr_ehdr(img, ELFO_ET_DYN, shdr_off, 6u, 5u);
        memcpy(img + dynstr_off, dynstr, sizeof(dynstr) - 1u);
        memcpy(img + shst_off, shstrs, sizeof(shstrs) - 1u);

        wr_sym(img + dynsym_off + 0 * 24, 0u, 0u, 0u, 0u, 0u, 0ULL, 0ULL);
        wr_sym(img + dynsym_off + 1 * 24, 1u, ELFO_STB_GLOBAL, ELFO_STT_FUNC, ELFO_STV_DEFAULT, ELFO_SHN_UNDEF, 0ULL, 0ULL);
        wr_sym(img + dynsym_off + 2 * 24, 6u, ELFO_STB_GLOBAL, ELFO_STT_GNU_IFUNC, ELFO_STV_INTERNAL, 4u, 0x2000ULL, 16ULL);

        wr_rela(img + rela_off + 0 * 24, 0x3000ULL, 0u, ELFO_R_X86_64_RELATIVE, 0x1040);
        wr_rela(img + rela_off + 1 * 24, 0x3008ULL, 1u, ELFO_R_X86_64_JUMP_SLOT, 0);

        uint8_t *sh = img + shdr_off;
        wr_shdr(sh + 0 * 64, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        wr_shdr(sh + 1 * 64, 1u, ELFO_SHT_DYNSYM, ELFO_SHF_ALLOC, 0x100ULL, dynsym_off, 72ULL, 2u, 1u, 8ULL, 24ULL);
        wr_shdr(sh + 2 * 64, 9u, ELFO_SHT_STRTAB, ELFO_SHF_ALLOC, 0x200ULL, dynstr_off, sizeof(dynstr) - 1u, 0u, 0u, 1ULL, 0ULL);
        wr_shdr(sh + 3 * 64, 17u, ELFO_SHT_RELA, ELFO_SHF_ALLOC, 0x300ULL, rela_off, 48ULL, 1u, 4u, 8ULL, 24ULL);
        wr_shdr(sh + 4 * 64, 27u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_WRITE, 0x3000ULL, 0x98ULL, 8ULL, 0u, 0u, 8ULL, 0ULL);
        wr_shdr(sh + 5 * 64, 36u, ELFO_SHT_STRTAB, 0ULL, 0ULL, shst_off, sizeof(shstrs) - 1u, 0u, 0u, 1ULL, 0ULL);

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, total);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoSym syms[16];
        ElfoReloc relocs[16];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoSymbolSummary ysum;
        ElfoFinding fst[32];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 32u);
        size_t phn = 0u, shn = 0u, syn = 0u, ren = 0u;
        ElfoStatus st = elfo_inspect_complete(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                              shdrs, 16u, &shn, &ssum,
                                              syms, 16u, &syn, relocs, 16u, &ren,
                                              &ysum, &fl);
        CHECK(st == ELFO_OK && ysum.dynsym_count == 3u && ysum.unresolved_reloc_count == 0u,
              "ET_DYN DYNSYM & RELATIVE/JUMP_SLOT parsed cleanly");
        CHECK(syms[2].type == ELFO_STT_GNU_IFUNC && syms[2].visibility == ELFO_STV_INTERNAL &&
              strcmp(elfo_sym_type_str(syms[2].type), "GNU_IFUNC") == 0,
              "GNU_IFUNC & STV_INTERNAL decoded");
        CHECK(relocs[0].r_type == ELFO_R_X86_64_RELATIVE && relocs[0].sym_resolved &&
              relocs[1].r_type == ELFO_R_X86_64_JUMP_SLOT && strcmp(relocs[1].sym_name, "puts") == 0,
              "RELATIVE and JUMP_SLOT relocations decoded");
    }

    /* 3. SHT_SYMTAB_SHNDX resolution for SHN_XINDEX */
    {
        static const char shstrs[] = "\0.text\0.symtab\0.strtab\0.symtab_shndx\0.shstrtab\0";
        static const char strs[] = "\0ext_fn\0";
        const uint64_t sym_off   = 0x40ULL; /* 2 * 24 = 48 -> 0x70 */
        const uint64_t str_off   = 0x70ULL; /* 8 -> 0x78 */
        const uint64_t shndx_off = 0x78ULL; /* 2 * 4 = 8 -> 0x80 */
        const uint64_t shst_off  = 0x80ULL; /* 47 -> 0xaf, pad 0xc0 */
        const uint64_t shdr_off  = 0xc0ULL;
        const size_t total = (size_t)(shdr_off + 6u * ELFO_SHDR64_SIZE);
        memset(img, 0, total);
        wr_ehdr(img, ELFO_ET_REL, shdr_off, 6u, 5u);
        memcpy(img + str_off, strs, sizeof(strs) - 1u);
        memcpy(img + shst_off, shstrs, sizeof(shstrs) - 1u);

        wr_sym(img + sym_off + 0 * 24, 0u, 0u, 0u, 0u, 0u, 0ULL, 0ULL);
        wr_sym(img + sym_off + 1 * 24, 1u, ELFO_STB_GLOBAL, ELFO_STT_FUNC, ELFO_STV_DEFAULT, ELFO_SHN_XINDEX, 0ULL, 4ULL);
        w32(img + shndx_off + 0, 0u);
        w32(img + shndx_off + 4, 1u); /* resolves to section #1 (.text) */

        uint8_t *sh = img + shdr_off;
        wr_shdr(sh + 0 * 64, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        wr_shdr(sh + 1 * 64, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR, 0ULL, 0x38ULL, 4ULL, 0u, 0u, 4ULL, 0ULL);
        wr_shdr(sh + 2 * 64, 7u, ELFO_SHT_SYMTAB, 0ULL, 0ULL, sym_off, 48ULL, 3u, 1u, 8ULL, 24ULL);
        wr_shdr(sh + 3 * 64, 15u, ELFO_SHT_STRTAB, 0ULL, 0ULL, str_off, sizeof(strs) - 1u, 0u, 0u, 1ULL, 0ULL);
        wr_shdr(sh + 4 * 64, 23u, ELFO_SHT_SYMTAB_SHNDX, 0ULL, 0ULL, shndx_off, 8ULL, 2u, 0u, 4ULL, 4ULL);
        wr_shdr(sh + 5 * 64, 37u, ELFO_SHT_STRTAB, 0ULL, 0ULL, shst_off, sizeof(shstrs) - 1u, 0u, 0u, 1ULL, 0ULL);

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, total);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoSym syms[8];
        ElfoReloc relocs[8];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoSymbolSummary ysum;
        ElfoFinding fst[32];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 32u);
        size_t phn = 0u, shn = 0u, syn = 0u, ren = 0u;
        ElfoStatus st = elfo_inspect_complete(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                              shdrs, 16u, &shn, &ssum,
                                              syms, 8u, &syn, relocs, 8u, &ren,
                                              &ysum, &fl);
        CHECK(st == ELFO_OK && syms[1].uses_xindex && syms[1].resolved_shndx == 1u,
              "SHT_SYMTAB_SHNDX resolves SHN_XINDEX symbol cleanly");

        /* Negative: drop SHT_SYMTAB_SHNDX link -> ELFO-SYM-XINDEX-MISSING */
        w32(sh + 4 * 64 + 40, 0u);
        elfo_findings_init(&fl, fst, 32u);
        st = elfo_inspect_complete(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                   shdrs, 16u, &shn, &ssum,
                                   syms, 8u, &syn, relocs, 8u, &ren,
                                   &ysum, &fl);
        CHECK(st == ELFO_ERR_BAD_SYM && has_code(&fl, "ELFO-SYM-XINDEX-MISSING"),
              "missing SHT_SYMTAB_SHNDX triggers ELFO-SYM-XINDEX-MISSING");
    }

    /* 4. Negative / malformed symbol & relocation checks */
    {
        size_t sz = build_rel_fixture(img, sizeof(img));
        const uint64_t sym_off  = 0x90ULL;
        const uint64_t rela_off = 0x180ULL;
        const uint64_t shdr_off = 0x220ULL;

        /* Corrupt STN_UNDEF (sym 0 non-zero) */
        w64(img + sym_off + 0 * 24 + 8, 0xdeadbeefULL);
        /* Local/global mismatch: sym 2 (< sh_info=3) set to GLOBAL */
        img[sym_off + 2 * 24 + 4] = (uint8_t)((ELFO_STB_GLOBAL << 4) | ELFO_STT_SECTION);
        /* Sym 4 (>= sh_info=3) set to LOCAL */
        img[sym_off + 4 * 24 + 4] = (uint8_t)((ELFO_STB_LOCAL << 4) | ELFO_STT_NOTYPE);
        /* Sym 5 st_name OOB */
        w32(img + sym_off + 5 * 24 + 0, 9999u);
        /* Sym 3 st_shndx OOB (< SHN_LORESERVE && >= shdr_count) */
        w16(img + sym_off + 3 * 24 + 6, 42u);
        /* Reloc 0 sym_idx OOB */
        wr_rela(img + rela_off + 0 * 24, 0x04ULL, 99u, ELFO_R_X86_64_PC32, -4);
        /* Reloc 1 r_offset OOB on ET_REL (.text size is 64) */
        wr_rela(img + rela_off + 1 * 24, 0x100ULL, 4u, ELFO_R_X86_64_PLT32, -4);
        /* Reloc section .rel.text bad sh_info=99 */
        w32(img + shdr_off + 6 * 64 + 44, 99u);

        ElfoBuffer buf;
        elfo_buf_init(&buf, img, sz);
        ElfoHeader hdr;
        ElfoPhdr phdrs[4];
        ElfoShdr shdrs[16];
        ElfoSym syms[32];
        ElfoReloc relocs[32];
        ElfoProgramSummary psum;
        ElfoSectionSummary ssum;
        ElfoSymbolSummary ysum;
        ElfoFinding fst[64];
        ElfoFindingList fl;
        elfo_findings_init(&fl, fst, 64u);
        size_t phn = 0u, shn = 0u, syn = 0u, ren = 0u;

        ElfoStatus st = elfo_inspect_complete(&buf, &hdr, phdrs, 4u, &phn, &psum,
                                              shdrs, 16u, &shn, &ssum,
                                              syms, 32u, &syn, relocs, 32u, &ren,
                                              &ysum, &fl);
        CHECK(st != ELFO_OK && ysum.unresolved_reloc_count == 1u,
              "malformed symbols & relocations fail validation");
        CHECK(has_code(&fl, "ELFO-SYM-UNDEF-NONZERO"), "ELFO-SYM-UNDEF-NONZERO emitted");
        CHECK(has_code(&fl, "ELFO-SYM-ORDER-LOCAL"), "ELFO-SYM-ORDER-LOCAL emitted");
        CHECK(has_code(&fl, "ELFO-SYM-ORDER-GLOBAL"), "ELFO-SYM-ORDER-GLOBAL emitted");
        CHECK(has_code(&fl, "ELFO-SYM-NAME-OOB"), "ELFO-SYM-NAME-OOB emitted");
        CHECK(has_code(&fl, "ELFO-SYM-SHNDX-OOB"), "ELFO-SYM-SHNDX-OOB emitted");
        CHECK(has_code(&fl, "ELFO-RELA-SYM-OOB"), "ELFO-RELA-SYM-OOB emitted");
        CHECK(has_code(&fl, "ELFO-RELA-OFFSET-OOB"), "ELFO-RELA-OFFSET-OOB emitted");
        CHECK(has_code(&fl, "ELFO-RELA-BAD-INFO"), "ELFO-RELA-BAD-INFO emitted");
    }

    if (g_fail > 0) {
        printf("test_symbol: %d PASSED, %d FAIL\n", g_pass, g_fail);
        return 1;
    }
    printf("test_symbol: ALL PASS (%d checks)\n", g_pass);
    return 0;
}
