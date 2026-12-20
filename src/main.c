#include "elfoscope.h"
#include "elfo_tui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ELFO_CLI_MAX_FILE_BYTES (64ULL * 1024ULL * 1024ULL)
#define ELFO_CLI_MAX_PHDRS      ELFO_MAX_SANE_PHNUM
#define ELFO_CLI_MAX_SHDRS      ELFO_MAX_SANE_SHNUM
#define ELFO_CLI_MAX_FINDINGS   256u

typedef enum {
    CMD_INSPECT = 0,
    CMD_VALIDATE = 1,
    CMD_TUI = 2
} CliCommand;

static void print_usage(FILE *out) {
    fprintf(out,
            "ELFoscope %s — Understand every ELF binary.\n"
            "\n"
            "Usage:\n"
            "  elfoscope inspect [--json] <file>\n"
            "  elfoscope validate [--json] <file>\n"
            "  elfoscope tui [--text] [<file>]\n"
            "  elfoscope --help | --version\n"
            "\n"
            "Scope (v0.2):\n"
            "  ELF64 little-endian x86-64 headers, program headers (PT_LOAD), and sections.\n"
            "  Never loads or executes inspected binaries.\n",
            ELFOSCOPE_VERSION_STRING);
}

static void print_json_escaped(FILE *out, const char *s) {
    fputc('"', out);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            switch (*p) {
            case '"':
                fputs("\\\"", out);
                break;
            case '\\':
                fputs("\\\\", out);
                break;
            case '\b':
                fputs("\\b", out);
                break;
            case '\f':
                fputs("\\f", out);
                break;
            case '\n':
                fputs("\\n", out);
                break;
            case '\r':
                fputs("\\r", out);
                break;
            case '\t':
                fputs("\\t", out);
                break;
            default:
                if (*p < 0x20u) {
                    fprintf(out, "\\u%04x", *p);
                } else {
                    fputc((int)*p, out);
                }
                break;
            }
        }
    }
    fputc('"', out);
}

static void render_json(FILE *out,
                        const char *path,
                        size_t file_size,
                        ElfoStatus status,
                        bool header_decoded,
                        const ElfoHeader *hdr,
                        const ElfoPhdr *phdrs,
                        size_t phdr_count,
                        const ElfoProgramSummary *summary,
                        const ElfoShdr *shdrs,
                        size_t shdr_count,
                        const ElfoSectionSummary *sec_summary,
                        const ElfoFindingList *findings) {
    bool valid = (status == ELFO_OK) &&
                 (findings->error_count == 0u) &&
                 (findings->security_count == 0u);

    fprintf(out, "{\n");
    fprintf(out, "  \"tool\": \"ELFoscope\",\n");
    fprintf(out, "  \"version\": \"%s\",\n", ELFOSCOPE_VERSION_STRING);
    fprintf(out, "  \"file\": ");
    print_json_escaped(out, path);
    fprintf(out, ",\n");
    fprintf(out, "  \"file_size\": %zu,\n", file_size);
    fprintf(out, "  \"status_code\": %d,\n", (int)status);
    fprintf(out, "  \"status\": ");
    print_json_escaped(out, elfo_status_str(status));
    fprintf(out, ",\n");
    fprintf(out, "  \"valid\": %s,\n", valid ? "true" : "false");

    if (header_decoded) {
        fprintf(out, "  \"header\": {\n");
        fprintf(out, "    \"class\": ");
        print_json_escaped(out, elfo_class_str(hdr->ei_class));
        fprintf(out, ",\n");
        fprintf(out, "    \"data\": ");
        print_json_escaped(out, elfo_data_str(hdr->ei_data));
        fprintf(out, ",\n");
        fprintf(out, "    \"osabi\": ");
        print_json_escaped(out, elfo_osabi_str(hdr->ei_osabi));
        fprintf(out, ",\n");
        fprintf(out, "    \"type\": ");
        print_json_escaped(out, elfo_type_str(hdr->e_type));
        fprintf(out, ",\n");
        fprintf(out, "    \"machine\": ");
        print_json_escaped(out, elfo_machine_str(hdr->e_machine));
        fprintf(out, ",\n");
        fprintf(out, "    \"e_type\": %u,\n", hdr->e_type);
        fprintf(out, "    \"e_machine\": %u,\n", hdr->e_machine);
        fprintf(out, "    \"e_entry\": \"0x%llx\",\n", (unsigned long long)hdr->e_entry);
        fprintf(out, "    \"e_phoff\": %llu,\n", (unsigned long long)hdr->e_phoff);
        fprintf(out, "    \"e_shoff\": %llu,\n", (unsigned long long)hdr->e_shoff);
        fprintf(out, "    \"e_ehsize\": %u,\n", hdr->e_ehsize);
        fprintf(out, "    \"e_phentsize\": %u,\n", hdr->e_phentsize);
        fprintf(out, "    \"e_phnum\": %u,\n", hdr->e_phnum);
        fprintf(out, "    \"e_shentsize\": %u,\n", hdr->e_shentsize);
        fprintf(out, "    \"e_shnum\": %u,\n", hdr->e_shnum);
        fprintf(out, "    \"e_shstrndx\": %u\n", hdr->e_shstrndx);
        fprintf(out, "  },\n");
    } else {
        fprintf(out, "  \"header\": null,\n");
    }

    fprintf(out, "  \"program_headers\": [\n");
    for (size_t i = 0u; i < phdr_count; i++) {
        const ElfoPhdr *p = &phdrs[i];
        char flags[4];
        elfo_pflags_str(p->p_flags, flags);
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", p->index);
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_ptype_str(p->p_type));
        fprintf(out, ",\n");
        fprintf(out, "      \"p_type\": %u,\n", p->p_type);
        fprintf(out, "      \"flags\": \"%s\",\n", flags);
        fprintf(out, "      \"p_flags\": %u,\n", p->p_flags);
        fprintf(out, "      \"p_offset\": \"0x%llx\",\n", (unsigned long long)p->p_offset);
        fprintf(out, "      \"p_vaddr\": \"0x%llx\",\n", (unsigned long long)p->p_vaddr);
        fprintf(out, "      \"p_paddr\": \"0x%llx\",\n", (unsigned long long)p->p_paddr);
        fprintf(out, "      \"p_filesz\": %llu,\n", (unsigned long long)p->p_filesz);
        fprintf(out, "      \"p_memsz\": %llu,\n", (unsigned long long)p->p_memsz);
        fprintf(out, "      \"p_align\": \"0x%llx\"\n", (unsigned long long)p->p_align);
        fprintf(out, "    }%s\n", (i + 1u < phdr_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"sections\": [\n");
    for (size_t i = 0u; i < shdr_count; i++) {
        const ElfoShdr *s = &shdrs[i];
        char sflags[8];
        elfo_shflags_str(s->sh_flags, sflags);
        fprintf(out, "    {\n");
        fprintf(out, "      \"index\": %u,\n", s->index);
        fprintf(out, "      \"name\": ");
        print_json_escaped(out, s->name);
        fprintf(out, ",\n");
        fprintf(out, "      \"sh_name\": %u,\n", s->sh_name);
        fprintf(out, "      \"type\": ");
        print_json_escaped(out, elfo_shtype_str(s->sh_type));
        fprintf(out, ",\n");
        fprintf(out, "      \"sh_type\": %u,\n", s->sh_type);
        fprintf(out, "      \"flags\": \"%s\",\n", sflags);
        fprintf(out, "      \"sh_flags\": \"0x%llx\",\n", (unsigned long long)s->sh_flags);
        fprintf(out, "      \"sh_addr\": \"0x%llx\",\n", (unsigned long long)s->sh_addr);
        fprintf(out, "      \"sh_offset\": \"0x%llx\",\n", (unsigned long long)s->sh_offset);
        fprintf(out, "      \"sh_size\": %llu,\n", (unsigned long long)s->sh_size);
        fprintf(out, "      \"sh_link\": %u,\n", s->sh_link);
        fprintf(out, "      \"sh_info\": %u,\n", s->sh_info);
        fprintf(out, "      \"sh_addralign\": \"0x%llx\",\n", (unsigned long long)s->sh_addralign);
        fprintf(out, "      \"sh_entsize\": %llu\n", (unsigned long long)s->sh_entsize);
        fprintf(out, "    }%s\n", (i + 1u < shdr_count) ? "," : "");
    }
    fprintf(out, "  ],\n");

    fprintf(out, "  \"section_summary\": {\n");
    fprintf(out, "    \"effective_shnum\": %u,\n", sec_summary->effective_shnum);
    fprintf(out, "    \"effective_shstrndx\": %u,\n", sec_summary->effective_shstrndx);
    fprintf(out, "    \"extended_shnum\": %s,\n", sec_summary->extended_shnum ? "true" : "false");
    fprintf(out, "    \"extended_shstrndx\": %s,\n", sec_summary->extended_shstrndx ? "true" : "false");
    fprintf(out, "    \"progbits\": %u,\n", sec_summary->progbits_count);
    fprintf(out, "    \"nobits\": %u,\n", sec_summary->nobits_count);
    fprintf(out, "    \"symtab\": %u,\n", sec_summary->symtab_count);
    fprintf(out, "    \"dynsym\": %u,\n", sec_summary->dynsym_count);
    fprintf(out, "    \"strtab\": %u,\n", sec_summary->strtab_count);
    fprintf(out, "    \"rela\": %u,\n", sec_summary->rela_count);
    fprintf(out, "    \"rel\": %u,\n", sec_summary->rel_count);
    fprintf(out, "    \"alloc_wx\": %u,\n", sec_summary->alloc_wx_count);
    fprintf(out, "    \"file_overlaps\": %u,\n", sec_summary->file_overlap_count);
    fprintf(out, "    \"va_overlaps\": %u\n", sec_summary->va_overlap_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"summary\": {\n");
    fprintf(out, "    \"pt_load_count\": %u,\n", summary->load_count);
    fprintf(out, "    \"wx_segments\": %u,\n", summary->wx_count);
    fprintf(out, "    \"exec_segments\": %u,\n", summary->exec_count);
    fprintf(out, "    \"va_overlaps\": %u,\n", summary->overlap_va_count);
    fprintf(out, "    \"file_overlaps\": %u,\n", summary->overlap_file_count);
    fprintf(out, "    \"gnu_stack_present\": %s,\n", summary->has_gnu_stack ? "true" : "false");
    fprintf(out, "    \"gnu_stack_executable\": %s,\n", summary->gnu_stack_exec ? "true" : "false");
    fprintf(out, "    \"warnings\": %zu,\n", findings->warn_count);
    fprintf(out, "    \"errors\": %zu,\n", findings->error_count);
    fprintf(out, "    \"security_findings\": %zu\n", findings->security_count);
    fprintf(out, "  },\n");

    fprintf(out, "  \"findings\": [\n");
    for (size_t i = 0u; i < findings->count; i++) {
        const ElfoFinding *f = &findings->items[i];
        fprintf(out, "    {\n");
        fprintf(out, "      \"severity\": ");
        print_json_escaped(out, elfo_severity_str(f->severity));
        fprintf(out, ",\n");
        fprintf(out, "      \"code\": ");
        print_json_escaped(out, f->code);
        fprintf(out, ",\n");
        fprintf(out, "      \"segment_index\": %d,\n", f->segment_index);
        fprintf(out, "      \"offset\": \"0x%llx\",\n", (unsigned long long)f->offset);
        fprintf(out, "      \"message\": ");
        print_json_escaped(out, f->message);
        fprintf(out, "\n    }%s\n", (i + 1u < findings->count) ? "," : "");
    }
    fprintf(out, "  ]\n");
    fprintf(out, "}\n");
}

static void render_text(FILE *out,
                        CliCommand cmd,
                        const char *path,
                        size_t file_size,
                        ElfoStatus status,
                        bool header_decoded,
                        const ElfoHeader *hdr,
                        const ElfoPhdr *phdrs,
                        size_t phdr_count,
                        const ElfoProgramSummary *summary,
                        const ElfoShdr *shdrs,
                        size_t shdr_count,
                        const ElfoSectionSummary *sec_summary,
                        const ElfoFindingList *findings) {
    bool valid = (status == ELFO_OK) &&
                 (findings->error_count == 0u) &&
                 (findings->security_count == 0u);

    fprintf(out, "ELFoscope v%s — %s (%zu bytes)\n",
            ELFOSCOPE_VERSION_STRING, path, file_size);
    fprintf(out, "Status : %s\n", valid ? "VALID" : elfo_status_str(status));

    if (cmd == CMD_INSPECT && header_decoded) {
        fprintf(out, "\nELF64 Header:\n");
        fprintf(out, "  Class       : %s (%u)\n", elfo_class_str(hdr->ei_class), hdr->ei_class);
        fprintf(out, "  Data        : %s (%u)\n", elfo_data_str(hdr->ei_data), hdr->ei_data);
        fprintf(out, "  OS/ABI      : %s (%u)\n", elfo_osabi_str(hdr->ei_osabi), hdr->ei_osabi);
        fprintf(out, "  Type        : %s\n", elfo_type_str(hdr->e_type));
        fprintf(out, "  Machine     : %s (%u)\n", elfo_machine_str(hdr->e_machine), hdr->e_machine);
        fprintf(out, "  Entry point : 0x%llx\n", (unsigned long long)hdr->e_entry);
        fprintf(out, "  Phdr table  : off=0x%llx entsize=%u count=%u\n",
                (unsigned long long)hdr->e_phoff, hdr->e_phentsize, hdr->e_phnum);
        fprintf(out, "  Shdr table  : off=0x%llx entsize=%u count=%u eff=%u shstrndx=%u%s\n",
                (unsigned long long)hdr->e_shoff, hdr->e_shentsize, hdr->e_shnum,
                sec_summary->effective_shnum, sec_summary->effective_shstrndx,
                (sec_summary->extended_shnum || sec_summary->extended_shstrndx) ? " [XINDEX]" : "");

        fprintf(out, "\nProgram Headers (%zu):\n", phdr_count);
        if (phdr_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx  Type           Flags  Offset             VAddr              FileSz     MemSz      Align\n");
            for (size_t i = 0u; i < phdr_count; i++) {
                const ElfoPhdr *p = &phdrs[i];
                char flags[4];
                elfo_pflags_str(p->p_flags, flags);
                fprintf(out, "  [%2u] %-13s  %-5s  0x%016llx 0x%016llx 0x%08llx 0x%08llx 0x%llx\n",
                        p->index, elfo_ptype_str(p->p_type), flags,
                        (unsigned long long)p->p_offset,
                        (unsigned long long)p->p_vaddr,
                        (unsigned long long)p->p_filesz,
                        (unsigned long long)p->p_memsz,
                        (unsigned long long)p->p_align);
            }
        }

        fprintf(out, "\nSection Headers (%zu):\n", shdr_count);
        if (shdr_count == 0u) {
            fprintf(out, "  (none)\n");
        } else {
            fprintf(out, "  Idx  Name              Type           Flags    Offset             Addr               Size       Lk  ES\n");
            for (size_t i = 0u; i < shdr_count; i++) {
                const ElfoShdr *s = &shdrs[i];
                char sflags[8];
                elfo_shflags_str(s->sh_flags, sflags);
                fprintf(out, "  [%2u] %-16.16s  %-13.13s  %-7s  0x%016llx 0x%016llx 0x%08llx %-3u %llu\n",
                        s->index,
                        s->name[0] ? s->name : "<unnamed>",
                        elfo_shtype_str(s->sh_type),
                        sflags,
                        (unsigned long long)s->sh_offset,
                        (unsigned long long)s->sh_addr,
                        (unsigned long long)s->sh_size,
                        s->sh_link,
                        (unsigned long long)s->sh_entsize);
            }
        }
    }

    fprintf(out, "\nPT_LOAD & Validation Summary:\n");
    fprintf(out, "  PT_LOAD segments : %u (exec=%u, W+X=%u, VA-overlaps=%u)\n",
            summary->load_count, summary->exec_count,
            summary->wx_count, summary->overlap_va_count);
    fprintf(out, "  Sections         : %u (PROGBITS=%u NOBITS=%u SYMTAB=%u STRTAB=%u RELA=%u REL=%u W+X=%u)\n",
            sec_summary->total_count, sec_summary->progbits_count, sec_summary->nobits_count,
            sec_summary->symtab_count + sec_summary->dynsym_count, sec_summary->strtab_count,
            sec_summary->rela_count, sec_summary->rel_count, sec_summary->alloc_wx_count);
    if (summary->has_load_bounds) {
        fprintf(out, "  Virtual span     : 0x%llx .. 0x%llx\n",
                (unsigned long long)summary->min_vaddr,
                (unsigned long long)summary->max_vaddr);
    }
    fprintf(out, "  Findings         : %zu error(s), %zu security, %zu warning(s)\n",
            findings->error_count, findings->security_count, findings->warn_count);

    for (size_t i = 0u; i < findings->count; i++) {
        const ElfoFinding *f = &findings->items[i];
        fprintf(out, "  - [%s] %s", elfo_severity_str(f->severity), f->code);
        if (f->segment_index >= 0) {
            fprintf(out, " (seg #%d)", f->segment_index);
        }
        fprintf(out, ": %s\n", f->message);
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(stderr);
        return 2;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        print_usage(stdout);
        return 0;
    }
    if (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-V") == 0) {
        printf("ELFoscope %s\n", ELFOSCOPE_VERSION_STRING);
        return 0;
    }

    CliCommand cmd;
    if (strcmp(argv[1], "inspect") == 0) {
        cmd = CMD_INSPECT;
    } else if (strcmp(argv[1], "validate") == 0) {
        cmd = CMD_VALIDATE;
    } else if (strcmp(argv[1], "tui") == 0) {
        cmd = CMD_TUI;
    } else {
        fprintf(stderr, "Unknown command: %s\n\n", argv[1]);
        print_usage(stderr);
        return 2;
    }

    bool json_mode = false;
    bool text_fallback = false;
    const char *path = NULL;
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0 && cmd != CMD_TUI) {
            json_mode = true;
        } else if (strcmp(argv[i], "--text") == 0 && cmd == CMD_TUI) {
            text_fallback = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 2;
        } else if (!path) {
            path = argv[i];
        } else {
            fprintf(stderr, "Unexpected extra argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (cmd == CMD_TUI) {
        return elfo_tui_run(path, text_fallback);
    }

    if (!path) {
        fprintf(stderr, "Missing ELF file path.\n");
        print_usage(stderr);
        return 2;
    }

    uint64_t file_size_u64 = 0ULL;
    ElfoStatus io_st = elfo_file_query_size(path, &file_size_u64);
    if (io_st != ELFO_OK) {
        fprintf(stderr, "Error reading '%s': %s\n", path, elfo_status_str(io_st));
        return 2;
    }
    if (file_size_u64 > ELFO_CLI_MAX_FILE_BYTES) {
        fprintf(stderr, "Error reading '%s': size %llu exceeds CLI limit (%llu bytes)\n",
                path, (unsigned long long)file_size_u64,
                (unsigned long long)ELFO_CLI_MAX_FILE_BYTES);
        return 2;
    }

    size_t alloc_size = (file_size_u64 > 0ULL) ? (size_t)file_size_u64 : 1u;
    uint8_t *file_buf = (uint8_t *)malloc(alloc_size);
    if (!file_buf) {
        fprintf(stderr, "Out of memory allocating %zu bytes for '%s'\n", alloc_size, path);
        return 2;
    }

    size_t bytes_read = 0u;
    io_st = elfo_file_read_bounded(path, file_buf, alloc_size, &bytes_read, NULL);
    if (io_st != ELFO_OK) {
        fprintf(stderr, "Error loading '%s': %s\n", path, elfo_status_str(io_st));
        free(file_buf);
        return 2;
    }

    ElfoBuffer buf;
    (void)elfo_buf_init(&buf, file_buf, bytes_read);

    static ElfoPhdr phdrs[ELFO_CLI_MAX_PHDRS];
    static ElfoShdr shdrs[ELFO_CLI_MAX_SHDRS];
    ElfoFinding findings_storage[ELFO_CLI_MAX_FINDINGS];
    ElfoFindingList findings;
    elfo_findings_init(&findings, findings_storage, ELFO_CLI_MAX_FINDINGS);

    ElfoHeader hdr;
    ElfoProgramSummary summary;
    ElfoSectionSummary sec_summary;
    size_t phdr_count = 0u;
    size_t shdr_count = 0u;

    ElfoStatus st = elfo_inspect_full(&buf, &hdr, phdrs, ELFO_CLI_MAX_PHDRS,
                                      &phdr_count, &summary,
                                      shdrs, ELFO_CLI_MAX_SHDRS,
                                      &shdr_count, &sec_summary, &findings);
    bool header_decoded = (bytes_read >= ELFO_EHDR64_SIZE) &&
                          (hdr.ei_magic[0] == 0x7Fu) &&
                          (hdr.ei_magic[1] == (uint8_t)'E') &&
                          (hdr.ei_magic[2] == (uint8_t)'L') &&
                          (hdr.ei_magic[3] == (uint8_t)'F') &&
                          (hdr.ei_class == ELFO_ELFCLASS64) &&
                          (hdr.ei_data == ELFO_ELFDATA2LSB);

    if (json_mode) {
        render_json(stdout, path, bytes_read, st, header_decoded, &hdr,
                    phdrs, phdr_count, &summary, shdrs, shdr_count, &sec_summary, &findings);
    } else {
        render_text(stdout, cmd, path, bytes_read, st, header_decoded, &hdr,
                    phdrs, phdr_count, &summary, shdrs, shdr_count, &sec_summary, &findings);
    }

    free(file_buf);

    if (st != ELFO_OK || findings.error_count > 0u || findings.security_count > 0u) {
        return 1;
    }
    return 0;
}
