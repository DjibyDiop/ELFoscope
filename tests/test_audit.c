#include "elfoscope.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                              \
    do {                                                              \
        if (cond) {                                                   \
            g_pass++;                                                 \
        } else {                                                      \
            g_fail++;                                                 \
            fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        }                                                             \
    } while (0)

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static void wr64(uint8_t *p, uint64_t v) {
    for (size_t i = 0u; i < 8u; i++) {
        p[i] = (uint8_t)((v >> (i * 8u)) & 0xFFu);
    }
}

static void init_ehdr(uint8_t *img,
                      uint16_t type,
                      uint64_t entry,
                      uint64_t phoff,
                      uint16_t phnum,
                      uint64_t shoff,
                      uint16_t shnum,
                      uint16_t shstrndx) {
    memset(img, 0, ELFO_EHDR64_SIZE);
    img[0] = 0x7Fu;
    img[1] = (uint8_t)'E';
    img[2] = (uint8_t)'L';
    img[3] = (uint8_t)'F';
    img[4] = ELFO_ELFCLASS64;
    img[5] = ELFO_ELFDATA2LSB;
    img[6] = ELFO_EV_CURRENT;
    wr16(img + 16u, type);
    wr16(img + 18u, ELFO_EM_X86_64);
    wr32(img + 20u, ELFO_EV_CURRENT);
    wr64(img + 24u, entry);
    wr64(img + 32u, phoff);
    wr64(img + 40u, shoff);
    wr16(img + 52u, ELFO_EHDR64_SIZE);
    wr16(img + 54u, phnum ? ELFO_PHDR64_SIZE : 0u);
    wr16(img + 56u, phnum);
    wr16(img + 58u, shnum ? ELFO_SHDR64_SIZE : 0u);
    wr16(img + 60u, shnum);
    wr16(img + 62u, shstrndx);
}

static void wr_phdr(uint8_t *p, uint32_t type, uint32_t flags,
                    uint64_t off, uint64_t va, uint64_t filesz, uint64_t memsz, uint64_t align) {
    wr32(p + 0u, type);
    wr32(p + 4u, flags);
    wr64(p + 8u, off);
    wr64(p + 16u, va);
    wr64(p + 24u, va);
    wr64(p + 32u, filesz);
    wr64(p + 40u, memsz);
    wr64(p + 48u, align);
}

static void wr_shdr(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags,
                    uint64_t addr, uint64_t off, uint64_t size,
                    uint32_t link, uint32_t info, uint64_t align, uint64_t entsize) {
    wr32(p + 0u, name);
    wr32(p + 4u, type);
    wr64(p + 8u, flags);
    wr64(p + 16u, addr);
    wr64(p + 24u, off);
    wr64(p + 32u, size);
    wr32(p + 40u, link);
    wr32(p + 44u, info);
    wr64(p + 48u, align);
    wr64(p + 56u, entsize);
}

static void wr_sym(uint8_t *p, uint32_t name, uint8_t bind, uint8_t type,
                   uint8_t other, uint16_t shndx, uint64_t val, uint64_t size) {
    wr32(p + 0u, name);
    p[4] = (uint8_t)(((bind & 0x0Fu) << 4) | (type & 0x0Fu));
    p[5] = other;
    wr16(p + 6u, shndx);
    wr64(p + 8u, val);
    wr64(p + 16u, size);
}

static void wr_rela(uint8_t *p, uint64_t off, uint32_t sym, uint32_t rtype, int64_t addend) {
    uint64_t info = (((uint64_t)sym) << 32) | (uint64_t)rtype;
    wr64(p + 0u, off);
    wr64(p + 8u, info);
    uint64_t add_u = 0ULL;
    memcpy(&add_u, &addend, sizeof(add_u));
    wr64(p + 16u, add_u);
}

static bool has_rule(const ElfoAuditReport *rep, const char *rule_id) {
    for (size_t i = 0u; i < rep->count; i++) {
        if (strcmp(rep->items[i].rule_id, rule_id) == 0) {
            return true;
        }
    }
    return false;
}

static ElfoStatus run_pipeline_audit(const uint8_t *bytes,
                                     size_t size,
                                     const ElfoAuditConfig *cfg,
                                     ElfoAuditReport *rep,
                                     ElfoAuditFinding *storage,
                                     size_t cap) {
    static ElfoPhdr phdrs[64];
    static ElfoShdr shdrs[128];
    static ElfoSym syms[256];
    static ElfoReloc relocs[256];
    static ElfoFinding pfindings_buf[128];

    ElfoBuffer buf;
    ElfoHeader hdr;
    ElfoProgramSummary psum;
    ElfoSectionSummary ssum;
    ElfoSymbolSummary ysum;
    ElfoFindingList pfindings;
    size_t ph_n = 0u, sh_n = 0u, sym_n = 0u, rel_n = 0u;

    (void)elfo_buf_init(&buf, bytes, size);
    elfo_findings_init(&pfindings, pfindings_buf, 128u);

    ElfoStatus st = elfo_inspect_complete(&buf, &hdr,
                                          phdrs, 64u, &ph_n, &psum,
                                          shdrs, 128u, &sh_n, &ssum,
                                          syms, 256u, &sym_n,
                                          relocs, 256u, &rel_n,
                                          &ysum, &pfindings);
    bool hdr_ok = (size >= ELFO_EHDR64_SIZE) &&
                  (hdr.ei_magic[0] == 0x7Fu) &&
                  (hdr.ei_magic[1] == (uint8_t)'E') &&
                  (hdr.ei_magic[2] == (uint8_t)'L') &&
                  (hdr.ei_magic[3] == (uint8_t)'F') &&
                  (hdr.ei_class == ELFO_ELFCLASS64) &&
                  (hdr.ei_data == ELFO_ELFDATA2LSB);

    ElfoAuditInput in;
    memset(&in, 0, sizeof(in));
    in.buf = &buf;
    in.hdr = &hdr;
    in.header_decoded = hdr_ok;
    in.phdrs = phdrs;
    in.phdr_count = ph_n;
    in.prog_summary = &psum;
    in.shdrs = shdrs;
    in.shdr_count = sh_n;
    in.sec_summary = &ssum;
    in.syms = syms;
    in.sym_count = sym_n;
    in.relocs = relocs;
    in.reloc_count = rel_n;
    in.sym_summary = &ysum;
    in.parse_findings = &pfindings;
    in.parse_status = st;

    return elfo_run_security_audit(&in, cfg, rep, storage, cap);
}

int main(void) {
    ElfoAuditFinding storage[128];
    ElfoAuditReport rep;

    /* 1. Clean hardened PIE + Full RELRO + NX stack */
    {
        static uint8_t img[16384];
        memset(img, 0, sizeof(img));
        /* Layout:
         * 0x0000..0x0040: Ehdr
         * 0x0040..0x0190: 6 Phdrs (LOAD RX, LOAD RW, DYNAMIC, GNU_STACK, GNU_RELRO, NULL/pad)
         * 0x1000..0x1020: .text (16 bytes)
         * 0x2000..0x2010: .init_array (8 bytes)
         * 0x2010..0x2050: .dynamic (DF_BIND_NOW + DT_NULL)
         * 0x2050..0x2060: .got (8 bytes)
         * 0x2100..0x2140: .shstrtab
         * 0x2200..0x2230: .symtab (2 syms: undef, main)
         * 0x2240..0x2260: .strtab
         * 0x2300..      : 7 Shdrs
         */
        const char shstr[] = "\0.text\0.init_array\0.dynamic\0.got\0.shstrtab\0.symtab\0.strtab\0";
        memcpy(img + 0x2100u, shstr, sizeof(shstr));
        const char strtab[] = "\0main\0";
        memcpy(img + 0x2240u, strtab, sizeof(strtab));

        /* Dynamic entries: DT_BIND_NOW (24), DT_FLAGS (30 -> DF_BIND_NOW), DT_NULL (0) */
        wr64(img + 0x2010u, 24ULL);
        wr64(img + 0x2018u, 0ULL);
        wr64(img + 0x2020u, 30ULL);
        wr64(img + 0x2028u, ELFO_DF_BIND_NOW);
        wr64(img + 0x2030u, 0ULL);
        wr64(img + 0x2038u, 0ULL);

        /* Symtab: 0=UNDEF, 1=main (FUNC in .text) */
        wr_sym(img + 0x2200u, 0u, 0u, 0u, 0u, 0u, 0ULL, 0ULL);
        wr_sym(img + 0x2218u, 1u, ELFO_STB_GLOBAL, ELFO_STT_FUNC, ELFO_STV_DEFAULT,
               1u, 0x1000ULL, 16ULL);

        init_ehdr(img, ELFO_ET_DYN, 0x1000ULL, 64ULL, 5u, 0x2300ULL, 8u, 5u);
        wr_phdr(img + 64u + 0u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
                0x1000ULL, 0x1000ULL, 0x20ULL, 0x20ULL, 0x1000ULL);
        wr_phdr(img + 64u + 1u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W,
                0x2000ULL, 0x2000ULL, 0x60ULL, 0x60ULL, 0x1000ULL);
        wr_phdr(img + 64u + 2u * 56u, ELFO_PT_DYNAMIC, ELFO_PF_R | ELFO_PF_W,
                0x2010ULL, 0x2010ULL, 0x40ULL, 0x40ULL, 8ULL);
        wr_phdr(img + 64u + 3u * 56u, ELFO_PT_GNU_STACK, ELFO_PF_R | ELFO_PF_W,
                0ULL, 0ULL, 0ULL, 0ULL, 16ULL);
        wr_phdr(img + 64u + 4u * 56u, ELFO_PT_GNU_RELRO, ELFO_PF_R,
                0x2000ULL, 0x2000ULL, 0x60ULL, 0x60ULL, 1ULL);

        /* Shdrs */
        wr_shdr(img + 0x2300u + 0u * 64u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        wr_shdr(img + 0x2300u + 1u * 64u, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
                0x1000ULL, 0x1000ULL, 0x10ULL, 0u, 0u, 16ULL, 0ULL);
        wr_shdr(img + 0x2300u + 2u * 64u, 7u, ELFO_SHT_INIT_ARRAY, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0x2000ULL, 0x2000ULL, 0x8ULL, 0u, 0u, 8ULL, 8ULL);
        wr_shdr(img + 0x2300u + 3u * 64u, 19u, ELFO_SHT_DYNAMIC, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0x2010ULL, 0x2010ULL, 0x40ULL, 7u, 0u, 8ULL, 16ULL);
        wr_shdr(img + 0x2300u + 4u * 64u, 28u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0x2050ULL, 0x2050ULL, 0x8ULL, 0u, 0u, 8ULL, 8ULL);
        wr_shdr(img + 0x2300u + 5u * 64u, 33u, ELFO_SHT_STRTAB, 0ULL,
                0ULL, 0x2100ULL, sizeof(shstr), 0u, 0u, 1ULL, 0ULL);
        wr_shdr(img + 0x2300u + 6u * 64u, 43u, ELFO_SHT_SYMTAB, 0ULL,
                0ULL, 0x2200ULL, 48ULL, 7u, 1u, 8ULL, 24ULL);
        wr_shdr(img + 0x2300u + 7u * 64u, 51u, ELFO_SHT_STRTAB, 0ULL,
                0ULL, 0x2240ULL, sizeof(strtab), 0u, 0u, 1ULL, 0ULL);

        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "clean hardened ELF audit returns ELFO_OK");
        CHECK(rep.verdict == ELFO_AUDIT_VERDICT_PASS && rep.risk_score == 0u && rep.count == 0u,
              "clean hardened ELF scores PASS with 0 findings and risk 0");
        CHECK(rep.has_gnu_relro && rep.has_bind_now && rep.is_pie_or_dyn && !rep.gnu_stack_exec,
              "clean hardened ELF mitigations detected accurately");
    }

    /* 2. Segment & permission violations: W+X, exec stack, missing RELRO, VA overlap, RW .text, flag mismatch, align */
    {
        static uint8_t img[16384];
        memset(img, 0, sizeof(img));
        const char shstr[] = "\0.text\0.init_array\0.rodata\0.shstrtab\0";
        memcpy(img + 0x2100u, shstr, sizeof(shstr));

        init_ehdr(img, ELFO_ET_DYN, 0x5000ULL, 64ULL, 5u, 0x2300ULL, 5u, 4u);
        /* seg 0: W+X PT_LOAD covering 0x1000..0x1040 (also RW over .text!) */
        wr_phdr(img + 64u + 0u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W | ELFO_PF_X,
                0x1000ULL, 0x1000ULL, 0x40ULL, 0x40ULL, 0x1000ULL);
        /* seg 1: RO PT_LOAD with zero align overlapping seg 0 at 0x1020..0x1060, covering writable .init_array */
        wr_phdr(img + 64u + 1u * 56u, ELFO_PT_LOAD, ELFO_PF_R,
                0x1020ULL, 0x1020ULL, 0x40ULL, 0x40ULL, 0ULL);
        /* seg 2: RX PT_LOAD with congruence mismatch (off=0x1100, va=0x3000, align=0x1000) */
        wr_phdr(img + 64u + 2u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
                0x1100ULL, 0x3000ULL, 0x20ULL, 0x20ULL, 0x1000ULL);
        /* seg 3: PT_DYNAMIC (no PT_GNU_RELRO!) */
        wr_phdr(img + 64u + 3u * 56u, ELFO_PT_DYNAMIC, ELFO_PF_R | ELFO_PF_W,
                0x1200ULL, 0x1200ULL, 0x10ULL, 0x10ULL, 8ULL);
        /* seg 4: Executable PT_GNU_STACK */
        wr_phdr(img + 64u + 4u * 56u, ELFO_PT_GNU_STACK, ELFO_PF_R | ELFO_PF_W | ELFO_PF_X,
                0ULL, 0ULL, 0ULL, 0ULL, 16ULL);

        wr_shdr(img + 0x2300u + 0u * 64u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        /* .text at 0x1000 (inside RWX seg 0) */
        wr_shdr(img + 0x2300u + 1u * 64u, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
                0x1000ULL, 0x1000ULL, 0x10ULL, 0u, 0u, 16ULL, 0ULL);
        /* .init_array at 0x1020 with SHF_WRITE inside RO seg 1 (flag mismatch!) */
        wr_shdr(img + 0x2300u + 2u * 64u, 7u, ELFO_SHT_INIT_ARRAY, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0x1020ULL, 0x1020ULL, 0x8ULL, 0u, 0u, 8ULL, 8ULL);
        /* .rodata at 0x1030 marked EXECINSTR inside seg 1 (non-exec!) */
        wr_shdr(img + 0x2300u + 3u * 64u, 19u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
                0x1030ULL, 0x1030ULL, 0x10ULL, 0u, 0u, 4ULL, 0ULL);
        wr_shdr(img + 0x2300u + 4u * 64u, 27u, ELFO_SHT_STRTAB, 0ULL,
                0ULL, 0x2100ULL, sizeof(shstr), 0u, 0u, 1ULL, 0ULL);

        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "segment violation audit completes");
        CHECK(rep.verdict == ELFO_AUDIT_VERDICT_FAIL, "segment violations yield FAIL verdict");
        CHECK(has_rule(&rep, "AUD-SEG-WX"), "AUD-SEG-WX triggered");
        CHECK(has_rule(&rep, "AUD-SEG-EXEC-STACK"), "AUD-SEG-EXEC-STACK triggered");
        CHECK(has_rule(&rep, "AUD-SEG-NO-RELRO"), "AUD-SEG-NO-RELRO triggered");
        CHECK(has_rule(&rep, "AUD-SEG-VA-OVERLAP"), "AUD-SEG-VA-OVERLAP triggered");
        CHECK(has_rule(&rep, "AUD-SEG-RW-SENSITIVE"), "AUD-SEG-RW-SENSITIVE triggered");
        CHECK(has_rule(&rep, "AUD-SEG-FLAG-MISMATCH"), "AUD-SEG-FLAG-MISMATCH triggered");
        CHECK(has_rule(&rep, "AUD-SEG-ALIGN"), "AUD-SEG-ALIGN triggered");
        CHECK(has_rule(&rep, "AUD-HDR-ENTRY-INVALID"), "AUD-HDR-ENTRY-INVALID triggered for e_entry 0x5000");
    }

    /* 3. Missing PT_GNU_STACK + Section anomalies (W+X sec, overlap, SHLIB, NOBITS exec, writable .eh_frame, exec .note.GNU-stack) */
    {
        uint8_t img[4096];
        memset(img, 0, sizeof(img));
        const char shstr[] = "\0.text\0.bss\0.eh_frame\0.note.GNU-stack\0.shlib\0.shstrtab\0";
        memcpy(img + 0x400u, shstr, sizeof(shstr));

        /* ET_REL with section layout anomalies */
        init_ehdr(img, ELFO_ET_REL, 0ULL, 0ULL, 0u, 0x600ULL, 7u, 6u);
        wr_shdr(img + 0x600u + 0u * 64u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        /* 1: W+X .text overlapping file bytes with sec 3 */
        wr_shdr(img + 0x600u + 1u * 64u, 1u, ELFO_SHT_PROGBITS,
                ELFO_SHF_ALLOC | ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR,
                0ULL, 0x100ULL, 0x40ULL, 0u, 0u, 16ULL, 0ULL);
        /* 2: SHT_NOBITS .bss with SHF_EXECINSTR */
        wr_shdr(img + 0x600u + 2u * 64u, 7u, ELFO_SHT_NOBITS,
                ELFO_SHF_ALLOC | ELFO_SHF_WRITE | ELFO_SHF_EXECINSTR,
                0ULL, 0x140ULL, 0x20ULL, 0u, 0u, 8ULL, 0ULL);
        /* 3: writable .eh_frame overlapping sec 1 */
        wr_shdr(img + 0x600u + 3u * 64u, 12u, ELFO_SHT_X86_64_UNWIND,
                ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0ULL, 0x120ULL, 0x40ULL, 0u, 0u, 8ULL, 0ULL);
        /* 4: executable .note.GNU-stack */
        wr_shdr(img + 0x600u + 4u * 64u, 22u, ELFO_SHT_PROGBITS,
                ELFO_SHF_EXECINSTR,
                0ULL, 0x160ULL, 0x0ULL, 0u, 0u, 1ULL, 0ULL);
        /* 5: SHT_SHLIB */
        wr_shdr(img + 0x600u + 5u * 64u, 38u, ELFO_SHT_SHLIB,
                0ULL, 0ULL, 0x180ULL, 0x10ULL, 0u, 0u, 1ULL, 0ULL);
        wr_shdr(img + 0x600u + 6u * 64u, 45u, ELFO_SHT_STRTAB,
                0ULL, 0ULL, 0x400ULL, sizeof(shstr), 0u, 0u, 1ULL, 0ULL);

        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "section anomaly audit completes");
        CHECK(has_rule(&rep, "AUD-SEC-WX"), "AUD-SEC-WX triggered");
        CHECK(has_rule(&rep, "AUD-SEC-FILE-OVERLAP"), "AUD-SEC-FILE-OVERLAP triggered");
        CHECK(has_rule(&rep, "AUD-SEC-NOBITS-ANOMALY"), "AUD-SEC-NOBITS-ANOMALY triggered");
        CHECK(has_rule(&rep, "AUD-SEC-WRITABLE-EH-FINI"), "AUD-SEC-WRITABLE-EH-FINI triggered");
        CHECK(has_rule(&rep, "AUD-SEC-EXEC-NOTE-STACK"), "AUD-SEC-EXEC-NOTE-STACK triggered");
        CHECK(has_rule(&rep, "AUD-SEC-SHLIB-ENTSIZE"), "AUD-SEC-SHLIB-ENTSIZE triggered");
    }

    /* 4. Symbols & Relocations anomalies: XINDEX missing, shndx OOB, sym val OOB, IFUNC, TEXTREL, bad sym, COPY, NO-PIE, missing GNU_STACK */
    {
        static uint8_t img[16384];
        memset(img, 0, sizeof(img));
        const char shstr[] = "\0.text\0.rodata\0.dynamic\0.rela.text\0.dynsym\0.dynstr\0.shstrtab\0";
        memcpy(img + 0x2200u, shstr, sizeof(shstr));
        const char dynstr[] = "\0bad_undef\0ifunc_fn\0oob_fn\0copy_sym\0";
        memcpy(img + 0x2300u, dynstr, sizeof(dynstr));

        /* Dynamic section with DT_TEXTREL (22) */
        wr64(img + 0x2000u, 22ULL);
        wr64(img + 0x2008u, 0ULL);
        wr64(img + 0x2010u, 0ULL);
        wr64(img + 0x2018u, 0ULL);

        /* dynsym at 0x2400: 5 entries */
        wr_sym(img + 0x2400u + 0u * 24u, 0u, 0u, 0u, 0u, 0u, 0ULL, 0ULL);
        /* sym 1: local hidden undef (type/vis mismatch) */
        wr_sym(img + 0x2400u + 1u * 24u, 1u, ELFO_STB_LOCAL, ELFO_STT_FUNC, ELFO_STV_HIDDEN,
               ELFO_SHN_UNDEF, 0ULL, 0ULL);
        /* sym 2: IFUNC in .text (0x401000..0x401020) */
        wr_sym(img + 0x2400u + 2u * 24u, 11u, ELFO_STB_GLOBAL, ELFO_STT_GNU_IFUNC, ELFO_STV_DEFAULT,
               1u, 0x401000ULL, 8ULL);
        /* sym 3: OOB value in .text + shndx OOB? Wait: test both OOB val (sec 1) and shndx OOB (sec 99) and XINDEX */
        wr_sym(img + 0x2400u + 3u * 24u, 20u, ELFO_STB_GLOBAL, ELFO_STT_FUNC, ELFO_STV_DEFAULT,
               1u, 0x401018ULL, 32ULL); /* exceeds 0x401020! */
        /* sym 4: SHN_XINDEX without SHT_SYMTAB_SHNDX */
        wr_sym(img + 0x2400u + 4u * 24u, 27u, ELFO_STB_GLOBAL, ELFO_STT_OBJECT, ELFO_STV_DEFAULT,
               ELFO_SHN_XINDEX, 0x402000ULL, 4ULL);

        /* .rela.text at 0x2500: 4 entries targeting .text (sec 1, non-writable EXECINSTR!) */
        /* 0: COPY reloc targeting .text -> triggers TEXTREL + COPY */
        wr_rela(img + 0x2500u + 0u * 24u, 0x401004ULL, 2u, ELFO_R_X86_64_COPY, 0);
        /* 1: GLOB_DAT without BIND_NOW */
        wr_rela(img + 0x2500u + 1u * 24u, 0x402008ULL, 2u, ELFO_R_X86_64_GLOB_DAT, 0);
        /* 2: invalid sym_idx 99 */
        wr_rela(img + 0x2500u + 2u * 24u, 0x401008ULL, 99u, ELFO_R_X86_64_64, 0);
        /* 3: RELATIVE with out-of-range negative addend */
        wr_rela(img + 0x2500u + 3u * 24u, 0x401090ULL, 0u, ELFO_R_X86_64_RELATIVE, -4096);

        init_ehdr(img, ELFO_ET_EXEC, 0x401000ULL, 64ULL, 3u, 0x2600ULL, 8u, 7u);
        wr_phdr(img + 64u + 0u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
                0x1000ULL, 0x401000ULL, 0x40ULL, 0x40ULL, 0x1000ULL);
        wr_phdr(img + 64u + 1u * 56u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W,
                0x2000ULL, 0x402000ULL, 0x200ULL, 0x200ULL, 0x1000ULL);
        wr_phdr(img + 64u + 2u * 56u, ELFO_PT_DYNAMIC, ELFO_PF_R | ELFO_PF_W,
                0x2000ULL, 0x402000ULL, 0x20ULL, 0x20ULL, 8ULL);

        wr_shdr(img + 0x2600u + 0u * 64u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        wr_shdr(img + 0x2600u + 1u * 64u, 1u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC | ELFO_SHF_EXECINSTR,
                0x401000ULL, 0x1000ULL, 0x20ULL, 0u, 0u, 16ULL, 0ULL);
        wr_shdr(img + 0x2600u + 2u * 64u, 7u, ELFO_SHT_PROGBITS, ELFO_SHF_ALLOC,
                0x401020ULL, 0x1020ULL, 0x10ULL, 0u, 0u, 4ULL, 0ULL);
        wr_shdr(img + 0x2600u + 3u * 64u, 15u, ELFO_SHT_DYNAMIC, ELFO_SHF_ALLOC | ELFO_SHF_WRITE,
                0x402000ULL, 0x2000ULL, 0x20ULL, 6u, 0u, 8ULL, 16ULL);
        wr_shdr(img + 0x2600u + 4u * 64u, 24u, ELFO_SHT_RELA, ELFO_SHF_ALLOC | ELFO_SHF_INFO_LINK,
                0ULL, 0x2500ULL, 96ULL, 5u, 1u, 8ULL, 24ULL);
        wr_shdr(img + 0x2600u + 5u * 64u, 35u, ELFO_SHT_DYNSYM, ELFO_SHF_ALLOC,
                0ULL, 0x2400ULL, 120ULL, 6u, 2u, 8ULL, 24ULL);
        wr_shdr(img + 0x2600u + 6u * 64u, 43u, ELFO_SHT_STRTAB, ELFO_SHF_ALLOC,
                0ULL, 0x2300ULL, sizeof(dynstr), 0u, 0u, 1ULL, 0ULL);
        wr_shdr(img + 0x2600u + 7u * 64u, 51u, ELFO_SHT_STRTAB, 0ULL,
                0ULL, 0x2200ULL, sizeof(shstr), 0u, 0u, 1ULL, 0ULL);

        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "sym/reloc audit completes");
        CHECK(has_rule(&rep, "AUD-SEG-NO-STACK"), "AUD-SEG-NO-STACK triggered");
        CHECK(has_rule(&rep, "AUD-SYM-STRIPPED"), "AUD-SYM-STRIPPED triggered");
        CHECK(has_rule(&rep, "AUD-SYM-TYPE-MISMATCH"), "AUD-SYM-TYPE-MISMATCH triggered");
        CHECK(has_rule(&rep, "AUD-SYM-IFUNC-UNIQUE"), "AUD-SYM-IFUNC-UNIQUE triggered");
        CHECK(has_rule(&rep, "AUD-SYM-VAL-OOB"), "AUD-SYM-VAL-OOB triggered");
        CHECK(has_rule(&rep, "AUD-SYM-XINDEX-MISSING"), "AUD-SYM-XINDEX-MISSING triggered");
        CHECK(has_rule(&rep, "AUD-REL-NO-PIE"), "AUD-REL-NO-PIE triggered");
        CHECK(has_rule(&rep, "AUD-REL-TEXTREL"), "AUD-REL-TEXTREL triggered");
        CHECK(has_rule(&rep, "AUD-REL-NO-BIND-NOW"), "AUD-REL-NO-BIND-NOW triggered");
        CHECK(has_rule(&rep, "AUD-REL-BAD-SYM"), "AUD-REL-BAD-SYM triggered");
        CHECK(has_rule(&rep, "AUD-REL-OFFSET-OOB"), "AUD-REL-OFFSET-OOB triggered");
        CHECK(has_rule(&rep, "AUD-REL-SUSPICIOUS"), "AUD-REL-SUSPICIOUS triggered");

        /* Test config filtering: disable AUD-REL-NO-PIE & min_severity = HIGH */
        ElfoAuditConfig cfg;
        elfo_audit_config_init(&cfg);
        cfg.min_severity = ELFO_AUDIT_SEV_HIGH;
        CHECK(elfo_audit_config_disable_rule(&cfg, "AUD-REL-TEXTREL"), "disable AUD-REL-TEXTREL");
        ElfoAuditReport rep2;
        CHECK(run_pipeline_audit(img, sizeof(img), &cfg, &rep2, storage, 128u) == ELFO_OK,
              "filtered audit completes");
        CHECK(!has_rule(&rep2, "AUD-REL-TEXTREL") && !has_rule(&rep2, "AUD-REL-NO-PIE"),
              "disabled rule and below-min-severity findings suppressed");
        CHECK(rep2.suppressed_count > 0u, "suppressed_count incremented");
        CHECK(rep2.counts[ELFO_AUDIT_SEV_LOW] == 0u && rep2.counts[ELFO_AUDIT_SEV_MED] == 0u,
              "filtered severity counts are zeroed");
    }

    /* 5. Header table overlap + integer overflow + strict threshold */
    {
        uint8_t img[512];
        memset(img, 0, sizeof(img));
        /* Phdr overlaps Shdr: phoff=64 (size 56 -> [64..120)), shoff=96 (size 64 -> [96..160)) */
        init_ehdr(img, ELFO_ET_REL, 0ULL, 64ULL, 1u, 96ULL, 1u, 0u);
        wr_phdr(img + 64u, ELFO_PT_NULL, 0u, 0ULL, 0ULL, 0ULL, 0ULL, 1ULL);
        wr_shdr(img + 96u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);

        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "phdr/shdr overlap audit completes");
        CHECK(has_rule(&rep, "AUD-HDR-TABLE-OVERLAP"), "AUD-HDR-TABLE-OVERLAP triggered");

        /* Integer overflow in PT_LOAD */
        memset(img, 0, sizeof(img));
        init_ehdr(img, ELFO_ET_EXEC, 0x401000ULL, 64ULL, 1u, 0ULL, 0u, 0u);
        wr_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
                UINT64_MAX - 8ULL, 0x401000ULL, 32ULL, 32ULL, 0x1000ULL);
        CHECK(run_pipeline_audit(img, sizeof(img), NULL, &rep, storage, 128u) == ELFO_OK,
              "overflow audit completes");
        CHECK(has_rule(&rep, "AUD-HDR-OVERFLOW"), "AUD-HDR-OVERFLOW triggered");
        CHECK(rep.verdict == ELFO_AUDIT_VERDICT_FAIL, "overflow triggers FAIL verdict");

        /* Strict fail_threshold = LOW turns WARN into FAIL */
        memset(img, 0, sizeof(img));
        init_ehdr(img, ELFO_ET_REL, 0ULL, 0ULL, 0u, 64ULL, 1u, 0u);
        wr_shdr(img + 64u, 0u, ELFO_SHT_NULL, 0ULL, 0ULL, 0ULL, 0ULL, 0u, 0u, 0ULL, 0ULL);
        ElfoAuditConfig scfg;
        elfo_audit_config_init(&scfg);
        CHECK(run_pipeline_audit(img, sizeof(img), &scfg, &rep, storage, 128u) == ELFO_OK,
              "non-strict ET_REL missing .note.GNU-stack finishes");
        CHECK(rep.verdict == ELFO_AUDIT_VERDICT_WARN, "default fail_threshold yields WARN on MED finding");
        scfg.fail_threshold = ELFO_AUDIT_SEV_LOW;
        CHECK(run_pipeline_audit(img, sizeof(img), &scfg, &rep, storage, 128u) == ELFO_OK,
              "strict ET_REL finishes");
        CHECK(rep.verdict == ELFO_AUDIT_VERDICT_FAIL, "strict fail_threshold=LOW turns WARN into FAIL");
    }

    if (g_fail > 0) {
        printf("test_audit: %d PASSED, %d FAILED\n", g_pass, g_fail);
        return 1;
    }
    printf("test_audit: ALL PASS (%d checks)\n", g_pass);
    return 0;
}
