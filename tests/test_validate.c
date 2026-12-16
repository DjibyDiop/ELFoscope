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

static void init_exec_hdr(uint8_t *img, uint64_t entry, uint16_t phnum) {
    memset(img, 0, ELFO_EHDR64_SIZE);
    img[0] = 0x7Fu;
    img[1] = (uint8_t)'E';
    img[2] = (uint8_t)'L';
    img[3] = (uint8_t)'F';
    img[4] = ELFO_ELFCLASS64;
    img[5] = ELFO_ELFDATA2LSB;
    img[6] = ELFO_EV_CURRENT;
    wr_u16(img + 16u, ELFO_ET_EXEC);
    wr_u16(img + 18u, ELFO_EM_X86_64);
    wr_u32(img + 20u, ELFO_EV_CURRENT);
    wr_u64(img + 24u, entry);
    wr_u64(img + 32u, 64ULL);
    wr_u16(img + 52u, ELFO_EHDR64_SIZE);
    wr_u16(img + 54u, ELFO_PHDR64_SIZE);
    wr_u16(img + 56u, phnum);
    wr_u16(img + 58u, ELFO_SHDR64_SIZE);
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

static bool has_finding_code(const ElfoFindingList *fl, const char *code) {
    for (size_t i = 0u; i < fl->count; i++) {
        if (strcmp(fl->items[i].code, code) == 0) {
            return true;
        }
    }
    return false;
}

int main(void) {
    uint8_t img[512];
    ElfoBuffer buf;
    ElfoHeader hdr;
    ElfoPhdr phdrs[16];
    ElfoFinding fstore[32];
    ElfoFindingList flist;
    ElfoProgramSummary sum;
    size_t ph_count = 0u;

    /* 1. Clean W^X-compliant ELF64 */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401100ULL, 2u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x40ULL, 0x40ULL, 0x1000ULL);
    write_phdr(img + 120u, ELFO_PT_GNU_STACK, ELFO_PF_R | ELFO_PF_W,
               0ULL, 0ULL, 0ULL, 0ULL, 16ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_OK,
          "clean ELF passes inspect");
    CHECK(flist.error_count == 0u && flist.security_count == 0u && flist.warn_count == 0u,
          "clean ELF produces zero findings");

    /* 2. W^X PT_LOAD + executable PT_GNU_STACK */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401100ULL, 2u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x40ULL, 0x40ULL, 0x1000ULL);
    write_phdr(img + 120u, ELFO_PT_GNU_STACK, ELFO_PF_R | ELFO_PF_W | ELFO_PF_X,
               0ULL, 0ULL, 0ULL, 0ULL, 16ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_OK,
          "W^X inspection finishes cleanly");
    CHECK(sum.wx_count == 1u && sum.gnu_stack_exec, "W^X and exec stack counted");
    CHECK(flist.security_count == 2u, "2 security findings raised");
    CHECK(has_finding_code(&flist, "ELFO-SEG-WX") && has_finding_code(&flist, "ELFO-STACK-EXEC"),
          "specific security finding codes recorded");

    /* 3. Segment file offset + filesz out of bounds */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401100ULL, 1u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x200ULL, 0x200ULL, 0x1000ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_ERR_OUT_OF_BOUNDS,
          "segment past EOF returns OOB");
    CHECK(has_finding_code(&flist, "ELFO-SEG-OOB"), "ELFO-SEG-OOB recorded");

    /* 4. Overlapping virtual ranges + congruence mismatch + filesz > memsz */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401100ULL, 2u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x40ULL, 0x200ULL, 0x1000ULL);
    write_phdr(img + 120u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_W,
               0x180ULL, 0x401200ULL, 0x40ULL, 0x20ULL, 0x1000ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_ERR_BAD_PHDR,
          "malformed segments return BAD_PHDR");
    CHECK(has_finding_code(&flist, "ELFO-SEG-FILESZ-GT-MEMSZ"), "filesz > memsz detected");
    CHECK(has_finding_code(&flist, "ELFO-SEG-CONGRUENCE"), "vaddr/offset congruence detected");
    CHECK(has_finding_code(&flist, "ELFO-SEG-VA-OVERLAP") && sum.overlap_va_count == 1u,
          "VA overlap detected");

    /* 5. Segment offset + filesz uint64 overflow and vaddr + memsz overflow */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401000ULL, 1u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               UINT64_MAX - 8ULL, UINT64_MAX - 16ULL, 32ULL, 64ULL, 0x1000ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_ERR_OVERFLOW,
          "segment arithmetic overflow rejected");
    CHECK(has_finding_code(&flist, "ELFO-SEG-OVERFLOW") && has_finding_code(&flist, "ELFO-SEG-VA-OVERFLOW"),
          "both file and VA overflows flagged");

    /* 6. Non-power-of-two alignment */
    memset(img, 0, sizeof(img));
    init_exec_hdr(img, 0x401100ULL, 1u);
    write_phdr(img + 64u, ELFO_PT_LOAD, ELFO_PF_R | ELFO_PF_X,
               0x100ULL, 0x401100ULL, 0x40ULL, 0x40ULL, 300ULL);
    (void)elfo_buf_init(&buf, img, sizeof(img));
    elfo_findings_init(&flist, fstore, 32u);
    CHECK(elfo_inspect_buffer(&buf, &hdr, phdrs, 16u, &ph_count, &sum, &flist) == ELFO_ERR_BAD_PHDR,
          "non-power-of-two alignment rejected");
    CHECK(has_finding_code(&flist, "ELFO-SEG-BAD-ALIGN"), "ELFO-SEG-BAD-ALIGN flagged");

    if (g_failures != 0) {
        fprintf(stderr, "test_validate: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_validate: ALL PASS\n");
    return 0;
}
