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

static void build_valid_ehdr(uint8_t out[64]) {
    memset(out, 0, 64u);
    out[0] = 0x7Fu;
    out[1] = (uint8_t)'E';
    out[2] = (uint8_t)'L';
    out[3] = (uint8_t)'F';
    out[4] = ELFO_ELFCLASS64;
    out[5] = ELFO_ELFDATA2LSB;
    out[6] = ELFO_EV_CURRENT;
    out[7] = 0u;
    wr_u16(out + 16u, ELFO_ET_EXEC);
    wr_u16(out + 18u, ELFO_EM_X86_64);
    wr_u32(out + 20u, ELFO_EV_CURRENT);
    wr_u64(out + 24u, 0x401000ULL);
    wr_u64(out + 32u, 0ULL);
    wr_u64(out + 40u, 0ULL);
    wr_u32(out + 48u, 0u);
    wr_u16(out + 52u, ELFO_EHDR64_SIZE);
    wr_u16(out + 54u, ELFO_PHDR64_SIZE);
    wr_u16(out + 56u, 0u);
    wr_u16(out + 58u, ELFO_SHDR64_SIZE);
    wr_u16(out + 60u, 0u);
    wr_u16(out + 62u, 0u);
}

int main(void) {
    uint8_t raw[64];
    ElfoBuffer buf;
    ElfoHeader hdr;
    ElfoFinding fstore[16];
    ElfoFindingList flist;

    /* 1. Valid minimal ELF64 header */
    build_valid_ehdr(raw);
    CHECK(elfo_buf_init(&buf, raw, sizeof(raw)) == ELFO_OK, "buf_init valid");
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_OK, "valid ELF64 header parses");
    CHECK(hdr.e_machine == ELFO_EM_X86_64 && hdr.e_entry == 0x401000ULL, "header fields decoded");
    CHECK(flist.error_count == 0u && flist.warn_count == 0u, "valid header has no findings");

    /* 2. Truncated < 4 bytes and < 64 bytes */
    (void)elfo_buf_init(&buf, raw, 3u);
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_TRUNCATED, "3-byte file rejected as truncated");
    (void)elfo_buf_init(&buf, raw, 63u);
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_TRUNCATED, "63-byte header rejected as truncated");

    /* 3. Bad magic */
    build_valid_ehdr(raw);
    raw[0] = 0x00u;
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_BAD_MAGIC, "bad magic rejected");

    /* 4. Unsupported ELF32 */
    build_valid_ehdr(raw);
    raw[4] = ELFO_ELFCLASS32;
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_UNSUPPORTED_CLASS, "ELF32 rejected");

    /* 5. Unsupported big-endian */
    build_valid_ehdr(raw);
    raw[5] = ELFO_ELFDATA2MSB;
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_UNSUPPORTED_ENDIAN, "big-endian rejected");

    /* 6. Unsupported machine (AArch64 = 183) */
    build_valid_ehdr(raw);
    wr_u16(raw + 18u, 183u);
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_UNSUPPORTED_MACHINE, "AArch64 rejected");

    /* 7. Malformed e_ehsize */
    build_valid_ehdr(raw);
    wr_u16(raw + 52u, 32u);
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_ERR_BAD_HEADER, "bad e_ehsize rejected");

    /* 8. Overflow in declared section header table produces warning without crash */
    build_valid_ehdr(raw);
    wr_u64(raw + 40u, UINT64_MAX - 10ULL);
    wr_u16(raw + 58u, 64u);
    wr_u16(raw + 60u, 2u);
    (void)elfo_buf_init(&buf, raw, sizeof(raw));
    elfo_findings_init(&flist, fstore, 16u);
    CHECK(elfo_parse_header(&buf, &hdr, &flist) == ELFO_OK, "header still parses when shdr overflows");
    CHECK(flist.warn_count == 1u && strcmp(flist.items[0].code, "ELFO-SHDR-HDR-OVERFLOW") == 0,
          "shdr overflow flagged cleanly");

    if (g_failures != 0) {
        fprintf(stderr, "test_header: %d failure(s)\n", g_failures);
        return 1;
    }
    printf("test_header: ALL PASS\n");
    return 0;
}
