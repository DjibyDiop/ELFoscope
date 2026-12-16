#include "elfoscope.h"

#include <stdio.h>

/* Example: caller-controlled zero-malloc inspection using a fixed stack buffer. */
int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <elf64-file>\n", argv[0]);
        return 2;
    }

    static uint8_t scratch[1024u * 1024u];
    size_t size = 0u;
    uint64_t exact_size = 0ULL;
    ElfoStatus io_st = elfo_file_read_bounded(argv[1], scratch, sizeof(scratch),
                                              &size, &exact_size);
    if (io_st != ELFO_OK) {
        fprintf(stderr, "Read failed (%s), exact_size=%llu\n",
                elfo_status_str(io_st), (unsigned long long)exact_size);
        return 2;
    }

    ElfoBuffer buf;
    (void)elfo_buf_init(&buf, scratch, size);

    ElfoHeader hdr;
    ElfoPhdr phdrs[64];
    ElfoFinding findings_buf[64];
    ElfoFindingList findings;
    elfo_findings_init(&findings, findings_buf, 64u);

    ElfoProgramSummary summary;
    size_t phdr_count = 0u;

    ElfoStatus st = elfo_inspect_buffer(&buf, &hdr, phdrs, 64u,
                                        &phdr_count, &summary, &findings);

    printf("status=%s type=%s machine=%s phdrs=%zu pt_load=%u errors=%zu security=%zu\n",
           elfo_status_str(st),
           elfo_type_str(hdr.e_type),
           elfo_machine_str(hdr.e_machine),
           phdr_count,
           summary.load_count,
           findings.error_count,
           findings.security_count);

    return (st == ELFO_OK && findings.error_count == 0u && findings.security_count == 0u) ? 0 : 1;
}
